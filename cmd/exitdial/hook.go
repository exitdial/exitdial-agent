package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/update"
)

// runAgentHook is the installer unit's ExecStopPost=-+ step: it runs as root, outside the agent's sandbox, after the
// agent process ended, on every stop. The sandboxed agent can neither delete the installer's token (/etc/...), nor
// disable its own unit, nor replace its binary, so it exits with a dedicated code and leaves a marker in its state
// directory; this hook does the rest. It is cheap and idempotent: no network, nothing at all unless the exit code
// and a marker say so. It reads no paths or commands from the marker: the paths are on the unit's command line.
// A marker must be a regular file (not a symlink) owned by the owner of the state directory (the unit's
// DynamicUser). Each action is one line on stdout (the journal).
//
//	removed (exit 79, marker file "removed"): delete --token, disable --unit, delete the state directory.
//	update (exit 80, a release staged in <state>/update): verify it again with this binary's own release key and
//	install it over --bin (temp file + rename, the previous binary kept as .prev) only if it is strictly newer and
//	reports that version itself; the unit then restarts the agent.
func runAgentHook(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent-hook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state", "", "the agent's state directory (absolute; systemd's symlink to /var/lib/private is followed)")
	token := fs.String("token", "", "the installer's token file, deleted after a removal (absolute)")
	unit := fs.String("unit", "", "the agent's unit name")
	bin := fs.String("bin", "", "the installed binary, replaced by a verified update (absolute)")
	systemctl := fs.String("systemctl", "systemctl", "systemctl to call (tests)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	if !safeDir(*state) || !safePath(*token) || !safePath(*bin) || !unitRe.MatchString(*unit) {
		fmt.Fprintln(stderr, "agent-hook: --state, --token and --bin must be absolute paths below /, --unit a unit name")
		return 2
	}
	// systemd sets EXIT_STATUS for ExecStopPost: the main process's exit code (or signal name)
	var marker string
	switch os.Getenv("EXIT_STATUS") {
	case fmt.Sprint(exitRemoved):
		marker = removedFile
	case fmt.Sprint(exitUpdate):
		marker = update.Dir
	default:
		return 0
	}
	dir, err := filepath.EvalSymlinks(*state)
	if err != nil || !safeDir(dir) {
		return 0
	}
	if !ownedMarker(dir, marker) {
		if _, err := os.Lstat(filepath.Join(dir, marker)); err == nil {
			fmt.Fprintf(stdout, "agent-hook: %s is not a marker the agent left (symlink, or another owner); nothing done\n", filepath.Join(dir, marker))
		}
		return 0
	}
	if marker == update.Dir {
		return installUpdate(dir, *bin, stdout, stderr)
	}
	code := 0
	switch err := os.Remove(*token); {
	case err == nil:
		fmt.Fprintf(stdout, "removed in the cabinet: %s deleted\n", *token)
	case !os.IsNotExist(err):
		fmt.Fprintf(stderr, "agent-hook: cannot delete %s: %v\n", *token, err)
		code = 1
	}
	cmd := exec.Command(*systemctl, "--no-block", "disable", *unit)
	cmd.Stdout, cmd.Stderr = stderr, stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "agent-hook: could not disable %s: %v\n", *unit, err)
		code = 1
	} else {
		fmt.Fprintf(stdout, "removed in the cabinet: %s disabled\n", *unit)
	}
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintf(stderr, "agent-hook: cannot delete %s: %v\n", dir, err)
		code = 1
	} else {
		if dir != *state {
			os.Remove(*state) // systemd's symlink /var/lib/<name> -> private/<name>
		}
		fmt.Fprintf(stdout, "removed in the cabinet: state directory %s deleted\n", dir)
	}
	return code
}

// ownedMarker reports a marker that is no symlink, is a regular file (removed) or directory (update), and has the
// state directory's owner, which is not root (the DynamicUser).
func ownedMarker(dir, name string) bool {
	di, err := os.Stat(dir)
	if err != nil {
		return false
	}
	mi, err := os.Lstat(filepath.Join(dir, name))
	if err != nil || mi.Mode()&os.ModeSymlink != 0 || (name == removedFile) != mi.Mode().IsRegular() || (name == update.Dir) != mi.IsDir() {
		return false
	}
	du, ok1 := ownerOf(di)
	mu, ok2 := ownerOf(mi)
	return ok1 && ok2 && du == mu && (du != 0 || allowRootOwner)
}

// allowRootOwner lets tests run the hook on files of their own user when that is root (it never is in the unit).
var allowRootOwner = false

// installUpdate installs the staged release over bin. Whatever happens, the staged files are removed, and the
// current binary stays unless the new one is fully in place (rename).
func installUpdate(state, bin string, stdout, stderr io.Writer) int {
	defer update.Clear(state)
	st, err := update.Verify(state)
	if err != nil {
		fmt.Fprintf(stderr, "agent-hook: staged update refused: %v\n", err)
		return 0
	}
	if !update.Newer(st.Version, version) {
		fmt.Fprintf(stderr, "agent-hook: staged update %s is not newer than %s; not installed\n", st.Version, version)
		return 0
	}
	if fi, err := os.Lstat(bin); err != nil || !fi.Mode().IsRegular() {
		fmt.Fprintf(stderr, "agent-hook: %s is not a regular file; update not installed\n", bin)
		return 0
	}
	tmp := bin + ".new"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, st.Binary, 0o755); err != nil {
		fmt.Fprintf(stderr, "agent-hook: %v\n", err)
		return 1
	}
	// the signature covers the binary, not the version file: the signed binary must report the version itself
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, tmp, "version").Output()
	if want := brand.Name + " " + st.Version; err != nil || strings.TrimSpace(string(out)) != want {
		os.Remove(tmp)
		fmt.Fprintf(stderr, "agent-hook: the staged binary does not run or does not report %s; not installed\n", st.Version)
		return 0
	}
	prev := bin + ".prev"
	os.Remove(prev)
	if err := os.Link(bin, prev); err != nil {
		fmt.Fprintf(stderr, "agent-hook: could not keep the previous binary as %s: %v\n", prev, err)
	}
	if err := os.Rename(tmp, bin); err != nil {
		os.Remove(tmp)
		fmt.Fprintf(stderr, "agent-hook: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "self-update: %s %s installed (the previous binary is %s)\n", brand.Name, st.Version, prev)
	return 0
}

var unitRe = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,100}\.service$`)

// safePath accepts an absolute, clean file path in a safeDir.
func safePath(p string) bool { return p != "" && safeDir(p) }

// safeDir accepts an absolute, clean path with at least two components (never / or /etc).
func safeDir(p string) bool {
	if p == "" || !filepath.IsAbs(p) && !(len(p) > 0 && p[0] == '/') {
		return false
	}
	c := filepath.ToSlash(filepath.Clean(p))
	if c != filepath.ToSlash(p) {
		return false
	}
	n := 0
	for _, r := range c {
		if r == '/' {
			n++
		}
	}
	return n >= 2
}
