package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/remote"
	"exitdial.com/checker/internal/update"
)

// fakeVersionEnv makes this test binary act as a release binary for `update` tests: run as `<bin> version`, it
// prints "exitdial <value>" and exits.
const fakeVersionEnv = "EXITDIAL_TEST_FAKE_VERSION"

func TestMain(m *testing.M) {
	if v := os.Getenv(fakeVersionEnv); v != "" && len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(brand.Name + " " + v)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeRelease serves release ver (this test binary as the asset for this platform) and /dl/latest/VERSION.
type fakeRelease struct {
	files map[string][]byte
	gets  int
}

func newFakeRelease(t *testing.T, ver string) *fakeRelease {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	update.TestKey(pub)
	t.Cleanup(func() { update.TestKey(nil) })
	sums := []byte(fmt.Sprintf("%x *%s\n", sha256.Sum256(bin), update.CLIAsset()))
	r := &fakeRelease{files: map[string][]byte{
		"latest/VERSION":              []byte(ver + "\n"),
		ver + "/checksums.txt":        sums,
		ver + "/checksums.txt.sig":    ed25519.Sign(priv, sums),
		ver + "/" + update.CLIAsset(): bin,
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.gets++
		b, ok := r.files[strings.TrimPrefix(req.URL.Path, "/dl/")]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	oldBase := update.Base
	update.Base = srv.URL + "/dl"
	t.Cleanup(func() { update.Base = oldBase })
	return r
}

// fakeSelf makes `update` replace a file in a fresh directory instead of this test binary.
func fakeSelf(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "bin", brand.Name)
	os.MkdirAll(filepath.Dir(exe), 0o755)
	os.WriteFile(exe, []byte("old binary"), 0o755)
	oldSelf, oldTmp := selfPath, tempDir
	selfPath = func() (string, error) { return exe, nil }
	tempDir = func() string { return filepath.Join(dir, "tmp") } // exe is not a temporary copy
	t.Cleanup(func() { selfPath, tempDir = oldSelf, oldTmp })
	t.Setenv(brand.StateDirEnv, filepath.Join(dir, "state"))
	return exe
}

func TestUpdateCommand(t *testing.T) {
	old := version
	version = "0.4.0"
	t.Cleanup(func() { version = old })
	r := newFakeRelease(t, "0.4.1")
	exe := fakeSelf(t)
	t.Setenv(fakeVersionEnv, "0.4.1")
	run1 := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"update"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}

	if code, out := run1("--check"); code != exitUpdateAvailable || !strings.Contains(out, "exitdial 0.4.1 is out (you have 0.4.0)") {
		t.Fatalf("--check: %d %s", code, out)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old binary" {
		t.Fatal("--check replaced the binary")
	}
	if c, ok := readLatest(stateDir()); !ok || c.Latest != "0.4.1" {
		t.Fatalf("lookup not cached: %+v", c)
	}

	// a signed binary that reports another version (an older signed release relabelled) is not installed
	t.Setenv(fakeVersionEnv, "0.3.0")
	if code, out := run1(); code != 1 || !strings.Contains(out, "nothing was changed") {
		t.Fatalf("wrong version: %d %s", code, out)
	}
	// a binary that does not match the signed checksums is not installed
	t.Setenv(fakeVersionEnv, "0.4.1")
	good := r.files["0.4.1/"+update.CLIAsset()]
	r.files["0.4.1/"+update.CLIAsset()] = append([]byte("x"), good...)
	if code, out := run1(); code != 1 || !strings.Contains(out, "SHA-256") {
		t.Fatalf("swapped binary: %d %s", code, out)
	}
	if b, _ := os.ReadFile(exe); string(b) != "old binary" {
		t.Fatal("replaced by a refused update")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), ".exitdial-update-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}

	r.files["0.4.1/"+update.CLIAsset()] = good
	if code, out := run1(); code != 0 || !strings.Contains(out, "updated: exitdial 0.4.0 -> 0.4.1") {
		t.Fatalf("update: %d %s", code, out)
	}
	if b, _ := os.ReadFile(exe); !bytes.Equal(b, good) {
		t.Fatal("not replaced")
	}
	if b, _ := os.ReadFile(exe + ".prev"); string(b) != "old binary" {
		t.Fatal("previous binary not kept")
	}

	version = "0.4.1"
	if code, out := run1(); code != 0 || !strings.Contains(out, "is up to date") {
		t.Fatalf("up to date: %d %s", code, out)
	}
	if code, _ := run1("extra"); code != 2 {
		t.Fatal("extra argument accepted")
	}
}

func TestUpdateTemporaryCopy(t *testing.T) {
	old := version
	version = "0.4.0"
	t.Cleanup(func() { version = old })
	newFakeRelease(t, "0.4.1")
	exe := fakeSelf(t)
	tempDir = func() string { return filepath.Dir(filepath.Dir(exe)) }
	var out, errb bytes.Buffer
	if code := run([]string{"update"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "temporary") {
		t.Fatalf("%d %s %s", code, out.String(), errb.String())
	}
	if b, _ := os.ReadFile(exe); string(b) != "old binary" {
		t.Fatal("a temporary copy was replaced")
	}
}

func TestUpdateNotice(t *testing.T) {
	old := version
	version = "0.4.0"
	t.Cleanup(func() { version = old })
	var b bytes.Buffer
	for _, v := range []string{"", "0.4.0", "0.3.9", "0.4.1-rc1", "junk"} {
		printNotice(&b, v)
	}
	if b.Len() != 0 {
		t.Fatalf("noted a release that is not newer: %q", b.String())
	}
	printNotice(&b, "0.4.1")
	if b.String() != "note: exitdial 0.4.1 is out (you have 0.4.0): run `exitdial update`\n" {
		t.Fatalf("%q", b.String())
	}
	// not a terminal: no lookup at all
	r := newFakeRelease(t, "0.4.1")
	fakeSelf(t)
	b.Reset()
	startUpdateNotice(&b)()
	noticeFromCache(&b)
	if b.Len() != 0 || r.gets != 0 {
		t.Fatalf("looked up or noted without a terminal: %q, %d requests", b.String(), r.gets)
	}
	// the cache survives a round trip and a damaged file reads as empty
	dir := t.TempDir()
	writeLatest(dir, latestCache{Checked: 42, Latest: "0.4.1"})
	if c, ok := readLatest(dir); !ok || c != (latestCache{Checked: 42, Latest: "0.4.1"}) {
		t.Fatalf("%+v", c)
	}
	os.WriteFile(filepath.Join(dir, latestFile), []byte("{"), 0o600)
	if _, ok := readLatest(dir); ok {
		t.Fatal("damaged cache read")
	}
}

// A release the hook did not install is not downloaded again on every restart (that would stop the agent at once,
// every time, so no check would run).
func TestUpdaterRefusedInstall(t *testing.T) {
	var logs bytes.Buffer
	now := time.Unix(1_765_000_000, 0)
	dir := t.TempDir()
	staged := 0
	newU := func(current string) *updater {
		u := newUpdater(dir, current, true, slog.New(slog.NewTextHandler(&logs, nil)), func() time.Time { return now })
		u.hook = true
		u.stage = func(context.Context, string, string) error { staged++; return nil }
		return u
	}
	v := "0.4.1"
	cfg := &remote.Config{Update: remote.Update{Auto: true, Latest: &v}}
	ctx := context.Background()
	u := newU("0.4.0")
	u.check(ctx, cfg)
	if staged != 1 || !u.staged || !fileExists(filepath.Join(dir, attemptFile)) {
		t.Fatalf("staged %d, %v", staged, u.staged)
	}
	// restarted, still 0.4.0: the hook refused it
	now = now.Add(2 * time.Minute)
	u = newU("0.4.0")
	u.check(ctx, cfg)
	if staged != 1 || u.staged || !strings.Contains(logs.String(), "was not installed") {
		t.Fatalf("downloaded again right after a refused install: %d\n%s", staged, logs.String())
	}
	now = now.Add(installRetry)
	u.check(ctx, cfg)
	if staged != 2 || !u.staged {
		t.Fatalf("not retried after installRetry: %d", staged)
	}
	// restarted on 0.4.1: installed, the record is gone
	logs.Reset()
	newU("0.4.1")
	if fileExists(filepath.Join(dir, attemptFile)) || !strings.Contains(logs.String(), "self-update installed") {
		t.Fatalf("record kept after the install\n%s", logs.String())
	}
}
