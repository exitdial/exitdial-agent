package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/term"
	"exitdial.com/checker/internal/update"
)

// `exitdial update` and the "a newer release is out" note of interactive commands. The agent does not use this: it
// learns the latest release from its signed cabinet config and updates through the installer's hook (remote.go).

// NoUpdateCheckEnv set to 1 turns the daily update check of interactive commands off (`exitdial update` still works).
const NoUpdateCheckEnv = "EXITDIAL_NO_UPDATE_CHECK"

const (
	latestFile = "latest-version" // in the state directory: when the newest release was last looked up, and what it was
	// updateCheckEvery is how often an interactive command looks up the newest release (at most).
	updateCheckEvery = 24 * time.Hour
	// noticeWait is the longest an interactive command waits for the lookup after its own work is done.
	noticeWait = 300 * time.Millisecond
	// exitUpdateAvailable is `update --check`'s exit code when a newer release exists.
	exitUpdateAvailable = 10
)

type latestCache struct {
	Checked int64  `json:"checked"` // unix seconds
	Latest  string `json:"latest"`
}

func readLatest(dir string) (latestCache, bool) {
	var c latestCache
	if dir == "" {
		return c, false
	}
	b, err := os.ReadFile(filepath.Join(dir, latestFile))
	if err != nil || len(b) > 256 || json.Unmarshal(b, &c) != nil {
		return latestCache{}, false
	}
	return c, true
}

func writeLatest(dir string, c latestCache) {
	if dir == "" || os.MkdirAll(dir, 0o700) != nil {
		return
	}
	b, _ := json.Marshal(c)
	f, err := os.CreateTemp(dir, ".latest-*")
	if err != nil {
		return
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil && cerr == nil {
		err = os.Rename(f.Name(), filepath.Join(dir, latestFile))
	}
	if err != nil {
		os.Remove(f.Name())
	}
}

// updateCheckOff reports whether interactive commands must not look up the newest release: turned off, in CI, or
// in a container (where `exitdial update` cannot help).
func updateCheckOff() bool {
	return os.Getenv(NoUpdateCheckEnv) == "1" || os.Getenv("CI") != "" || inContainer()
}

// startUpdateNotice starts looking up the newest release for an interactive command, at most once per
// updateCheckEvery (the answer is cached in the state directory), and returns a function to call when the command
// is done: it prints one note on w when a newer release exists, and reports whether it did. Only when w is a terminal; it never delays the
// command by more than noticeWait, and a lookup that fails is silent.
func startUpdateNotice(w io.Writer) func() bool {
	f, ok := w.(*os.File)
	if !ok || !term.IsTTY(f) || updateCheckOff() || selfTemporary() {
		return func() bool { return false }
	}
	dir := stateDir()
	c, _ := readLatest(dir)
	if time.Since(time.Unix(c.Checked, 0)) < updateCheckEvery && c.Checked <= time.Now().Unix() {
		return func() bool { return printNotice(w, c.Latest) }
	}
	done := make(chan string, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		v, err := update.Latest(ctx)
		if err != nil {
			v = c.Latest // keep the last answer; try again after updateCheckEvery
		}
		writeLatest(dir, latestCache{Checked: time.Now().Unix(), Latest: v})
		done <- v
	}()
	return func() bool {
		select {
		case v := <-done:
			return printNotice(w, v)
		case <-time.After(noticeWait):
			return printNotice(w, c.Latest)
		}
	}
}

// noticeFromCache prints the note from the cached lookup only (no network): for `version`.
func noticeFromCache(w io.Writer) {
	if f, ok := w.(*os.File); !ok || !term.IsTTY(f) || updateCheckOff() {
		return
	}
	if c, ok := readLatest(stateDir()); ok {
		printNotice(w, c.Latest)
	}
}

func printNotice(w io.Writer, latest string) bool {
	if !update.Newer(latest, version) {
		return false
	}
	fmt.Fprintf(w, "note: %s %s is out (you have %s): run `%s update`\n", brand.Name, latest, version, brand.Name)
	return true
}

// selfPath is this binary's real path (a variable for tests).
var selfPath = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// tempDir is the system's temporary directory (a variable for tests).
var tempDir = os.TempDir

// selfTemporary reports a binary run from the temporary directory, such as the one-off copy that the install
// command downloads, runs and deletes: replacing it would be pointless.
func selfTemporary() bool {
	exe, err := selfPath()
	if err != nil {
		return false
	}
	tmp, err := filepath.EvalSymlinks(tempDir())
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(tmp, exe)
	return err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)
}

func runUpdate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkOnly := fs.Bool("check", false, "only tell whether a newer release exists (exit 0 up to date, "+fmt.Sprint(exitUpdateAvailable)+" newer release, 1 could not check)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s update [--check]\n\nReplaces this binary with the newest release after checking its signature and SHA-256.\n\n", brand.Name)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	latest, err := update.Latest(lctx)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "could not check for updates: %s\n", term.Safe(err.Error()))
		return 1
	}
	writeLatest(stateDir(), latestCache{Checked: time.Now().Unix(), Latest: latest})
	if !update.Newer(latest, version) {
		fmt.Fprintf(stdout, "%s %s is up to date (newest release: %s)\n", brand.Name, version, latest)
		return 0
	}
	if *checkOnly {
		fmt.Fprintf(stdout, "%s %s is out (you have %s): run `%s update`\n", brand.Name, latest, version, brand.Name)
		return exitUpdateAvailable
	}

	asset := update.CLIAsset()
	exe, err := selfPath()
	switch {
	case inContainer():
		fmt.Fprintf(stderr, "%s %s is out (you have %s); this is a container: pull the new image instead\n", brand.Name, latest, version)
		return 1
	case asset == "":
		fmt.Fprintf(stderr, "%s %s is out, but no release is built for %s/%s: build it from source\n", brand.Name, latest, runtime.GOOS, runtime.GOARCH)
		return 1
	case err != nil:
		fmt.Fprintf(stderr, "cannot find this binary to replace it: %v\n", err)
		return 1
	case selfTemporary():
		fmt.Fprintf(stdout, "%s %s is out; this copy is temporary (the install command downloads the newest release every time), so nothing is replaced\n", brand.Name, latest)
		return 0
	}
	dctx, dcancel := context.WithTimeout(ctx, 10*time.Minute)
	defer dcancel()
	return replaceSelf(dctx, exe, asset, latest, stdout, stderr)
}

// replaceSelf downloads release latest next to exe, checks its signature and SHA-256 and that it runs and reports
// that version, then puts it in exe's place, keeping the old binary as exe.prev. Anything that fails leaves exe as
// it was.
func replaceSelf(ctx context.Context, exe, asset, latest string, stdout, stderr io.Writer) int {
	dir := filepath.Dir(exe)
	fi, err := os.Stat(exe)
	if err != nil {
		fmt.Fprintf(stderr, "update failed: %v\n", err)
		return 1
	}
	pattern := "." + brand.Name + "-update-*"
	if runtime.GOOS == "windows" {
		pattern += ".exe" // Windows runs only .exe files
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		how := "run it again as the owner of " + dir + ", for example: sudo " + brand.Name + " update"
		if runtime.GOOS == "windows" {
			how = "run it again from a terminal opened as administrator"
		}
		fmt.Fprintf(stderr, "cannot write to %s (%v): %s\n", dir, err, how)
		return 1
	}
	tmp := f.Name()
	defer os.Remove(tmp) // gone already once it took exe's place
	fmt.Fprintf(stderr, "downloading %s %s (%s)...\n", brand.Name, latest, asset)
	err = update.Download(ctx, latest, asset, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, fi.Mode().Perm()|0o100)
	}
	if err != nil {
		fmt.Fprintf(stderr, "update failed, nothing was changed: %s\n", term.Safe(err.Error()))
		return 1
	}
	// the signature covers the binary, not the version file: the signed binary must report the version itself
	vctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	out, err := exec.CommandContext(vctx, tmp, "version").Output()
	cancel()
	if want := brand.Name + " " + latest; err != nil || strings.TrimSpace(string(out)) != want {
		fmt.Fprintf(stderr, "update failed, nothing was changed: the downloaded binary does not run here or does not report %s\n", latest)
		return 1
	}
	prev := exe + ".prev"
	kept, err := swapIn(tmp, exe, prev)
	if err != nil {
		fmt.Fprintf(stderr, "update failed: %v\n", err)
		return 1
	}
	if kept {
		fmt.Fprintf(stdout, "updated: %s %s -> %s (the previous binary is %s)\n", brand.Name, version, latest, prev)
	} else {
		fmt.Fprintf(stdout, "updated: %s %s -> %s\n", brand.Name, version, latest)
	}
	if runtime.GOOS == "linux" && exe == "/usr/local/bin/"+brand.Name {
		if _, err := os.Stat("/etc/systemd/system/" + brand.Name + "-agent.service"); err == nil {
			fmt.Fprintf(stdout, "the agent service still runs the old version until it restarts: sudo systemctl restart %s-agent\n", brand.Name)
		}
	}
	return 0
}

// swapIn puts the file tmp in exe's place and keeps exe as prev (kept says whether it could). On Unix exe stays in place until an atomic rename
// replaces it; Windows cannot replace a running executable, but can rename it, so it is moved aside first and put
// back if the new one cannot take its place.
func swapIn(tmp, exe, prev string) (kept bool, err error) {
	if runtime.GOOS != "windows" {
		os.Remove(prev)
		kept = os.Link(exe, prev) == nil // without a copy of the old binary the update itself can still go on
		return kept, os.Rename(tmp, exe)
	}
	if err := os.Remove(prev); err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("cannot remove %s (is an older %s still running?): %w", prev, brand.Name, err)
	}
	if err := os.Rename(exe, prev); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, exe); err != nil {
		if rerr := os.Rename(prev, exe); rerr != nil {
			return false, fmt.Errorf("%w; and the previous binary could not be put back, it is %s", err, prev)
		}
		return false, err
	}
	return true, nil
}
