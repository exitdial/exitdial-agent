package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/remote"
	"exitdial.com/checker/internal/update"
)

const (
	testEnrollKey = "edk_" + "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"
	testAgentCred = "eda_ccccccccccccccccccccccccccccccccccccccccccc"
)

const shopCheck = `{"id":"my-site","title":"My site","request":{"method":"GET","url":"https://shop.example.com/"},"match":[{"when":{"status":["2xx"]},"then":"ok","detail":"Expected answer"}],"default":"auto"}`

// cabinet returns a config body for the credential, as the Worker builds it.
func cabinet(version int, fields string) func(string) string {
	return func(cred string) string {
		return fmt.Sprintf(`{"schema":1,"version":%d,"for":%q,"poll_sec":60,"remove":false,"paused":false,"exit":null,"interval_sec":null,"services":null,"family":null,"timeout_sec":null,"update":{"auto":false,"latest":null},"custom":null,"test_requests":[]%s}`,
			version, remote.Fingerprint(cred), fields)
	}
}

func enrollFake(t *testing.T) *fakeAPI {
	f := newFakeAPI(t)
	f.enrollKey, f.enrollToken, f.token = testEnrollKey, testAgentCred, testAgentCred
	return f
}

func agentRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"agent", "--once", "--timeout", "2s"}, args...), &out, &errb)
	logs := out.String() + errb.String()
	if strings.Contains(logs, testAgentCred) || strings.Contains(logs, testEnrollKey[8:]) {
		t.Fatalf("a credential leaked into the output:\n%s", logs)
	}
	return code, logs
}

func TestEnrollAndRemoteConfig(t *testing.T) {
	f := enrollFake(t)
	f.config = cabinet(3, `,"services":["netflix"],"custom":{"version":1,"checks":[`+shopCheck+`]},
	  "test_requests":[{"id":"Zk3test001","expires_at":4102444800,"check":`+shopCheck+`}]`)
	f.config = func(base func(string) string) func(string) string {
		return func(c string) string { return strings.Replace(base(c), `,"services":null`, "", 1) }
	}(f.config)

	code, logs := agentRun(t, "--enroll", testEnrollKey)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, logs)
	}
	// enrolled once, by hostname, and the credential is stored for this user only
	if len(f.enrolled) != 1 || f.enrolled[0].Hostname == "" || f.enrolled[0].Version == "" {
		t.Fatalf("enrolled %+v", f.enrolled)
	}
	credPath := filepath.Join(os.Getenv("EXITDIAL_STATE_DIR"), credentialFile)
	if tok, ok := readCredential(credPath); !ok || tok != testAgentCred {
		t.Fatalf("credential not stored: %q", tok)
	}
	if fi, _ := os.Stat(credPath); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode %v", fi.Mode())
	}
	// the run used the cabinet's settings: only netflix, plus the cabinet's custom check; no label (the cabinet names it)
	d := f.posted
	if d == nil || len(d.Results) != 1 || d.Results[0].ID != "netflix" || len(d.Custom) != 1 || d.Custom[0].ID != "my-site" || d.Custom[0].Status != check.OK || d.Label != "" {
		t.Fatalf("posted %+v\n%s", d, logs)
	}
	if f.ingestAuth != "Bearer "+testAgentCred || f.configAuth[0] != testAgentCred {
		t.Fatalf("auth %q %v", f.ingestAuth, f.configAuth)
	}
	// the test request ran once and its result went back
	if len(f.testResults) != 1 || f.testResults[0] != "Zk3test001:ok:Bearer "+testAgentCred {
		t.Fatalf("test results %v", f.testResults)
	}
	if _, ok := (remote.Store{Dir: os.Getenv("EXITDIAL_STATE_DIR")}).Load(); !ok {
		t.Fatal("config not stored")
	}

	// the next start uses the stored credential (the key is ignored) and polls with the stored ETag
	code, logs = agentRun(t, "--enroll", testEnrollKey)
	if code != 0 || len(f.enrolled) != 1 || !strings.Contains(logs, "enrollment key is not used") {
		t.Fatalf("exit %d enrolled %d\n%s", code, len(f.enrolled), logs)
	}
	if e := f.configETags[len(f.configETags)-1]; e == "" {
		t.Fatal("no If-None-Match on a restart")
	}
	// local flags win: --only replaces the cabinet's services
	if code, logs = agentRun(t, "--only", "dazn"); code != 0 || len(f.posted.Results) != 1 || f.posted.Results[0].ID != "dazn" {
		t.Fatalf("exit %d posted %+v\n%s", code, f.posted, logs)
	}
	// --remote-config=off: no polls, local defaults only
	n := len(f.configAuth)
	if code, logs = agentRun(t, "--remote-config=off"); code != 0 || len(f.configAuth) != n || len(f.posted.Results) != 2 || len(f.posted.Custom) != 0 {
		t.Fatalf("exit %d polls %d posted %+v\n%s", code, len(f.configAuth)-n, f.posted, logs)
	}
}

func TestRemotePausedAndRemoved(t *testing.T) {
	f := enrollFake(t)
	f.config = cabinet(1, "")
	f.config = func(c string) string { return strings.Replace(cabinet(1, "")(c), `"paused":false`, `"paused":true`, 1) }
	if code, logs := agentRun(t, "--enroll", testEnrollKey); code != 0 || f.posted != nil || !strings.Contains(logs, "paused in the cabinet") {
		t.Fatalf("exit %d posted %v\n%s", code, f.posted, logs)
	}
	f.config = func(c string) string {
		return strings.Replace(cabinet(2, "")(c), `"remove":false,"paused":false`, `"remove":true,"paused":true`, 1)
	}
	code, logs := agentRun(t)
	if code != exitRemoved {
		t.Fatalf("exit %d\n%s", code, logs)
	}
	dir := os.Getenv("EXITDIAL_STATE_DIR")
	if _, ok := readCredential(filepath.Join(dir, credentialFile)); ok {
		t.Fatal("credential kept after removal")
	}
	if _, ok := (remote.Store{Dir: dir}).Load(); ok || !wasRemoved(dir, testAgentCred) {
		t.Fatal("config kept or no removal marker")
	}
	// it never enrols again from here
	if code, logs = agentRun(t, "--enroll", testEnrollKey); code != exitRemoved || len(f.enrolled) != 1 || !strings.Contains(logs, "removed in the cabinet") {
		t.Fatalf("exit %d enrolled %d\n%s", code, len(f.enrolled), logs)
	}
}

func TestEnrollOnlyAndBadKey(t *testing.T) {
	f := enrollFake(t)
	cred := filepath.Join(t.TempDir(), "etc", "token")
	var out, errb bytes.Buffer
	if code := run([]string{"agent", "--enroll-only", "--credential-file", cred, "--enroll", testEnrollKey}, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
	if tok, ok := readCredential(cred); !ok || tok != testAgentCred || len(f.enrolled) != 1 {
		t.Fatalf("credential %q enrolled %d", tok, len(f.enrolled))
	}
	out.Reset()
	if code := run([]string{"agent", "--enroll-only", "--credential-file", cred, "--enroll", testEnrollKey}, &out, &errb); code != 0 || len(f.enrolled) != 1 || !strings.Contains(out.String(), "already enrolled") {
		t.Fatalf("exit %d enrolled %d\n%s", code, len(f.enrolled), out.String())
	}
	// a reset key: exit 78, nothing stored
	f.enrollKey = "edk_" + strings.Repeat("z", 43)
	other := filepath.Join(t.TempDir(), "token")
	if code := run([]string{"agent", "--enroll-only", "--credential-file", other, "--enroll", testEnrollKey}, &out, &errb); code != exitBadToken {
		t.Fatalf("exit %d\n%s", code, errb.String())
	}
	if _, err := os.Stat(other); err == nil {
		t.Fatal("credential written for a refused key")
	}
	// a malformed key and no token at all are flag errors; --dry-run accepts a key without enrolling
	if code := run([]string{"agent", "--enroll", "nope"}, &out, &errb); code != 2 {
		t.Fatalf("bad key: exit %d", code)
	}
	out.Reset()
	t.Setenv(EnrollEnv, testEnrollKey)
	n := len(f.enrolled)
	if code := run([]string{"agent", "--dry-run", "--credential-file", other}, &out, &errb); code != 0 || len(f.enrolled) != n || !strings.Contains(out.String(), "enrolment with the key") {
		t.Fatalf("dry run: exit %d enrolled %d\n%s", code, len(f.enrolled)-n, out.String())
	}
}

func TestAgentHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the hook runs on Linux; its stub systemctl is a shell script")
	}
	allowRootOwner = true // the test's files belong to whoever runs it
	t.Cleanup(func() { allowRootOwner = false })
	dir := t.TempDir()
	// systemd's DynamicUser layout: /var/lib/exitdial -> private/exitdial
	private, state := filepath.Join(dir, "lib", "private", "exitdial"), filepath.Join(dir, "lib", "exitdial")
	conf := filepath.Join(dir, "etc", "exitdial")
	token := filepath.Join(conf, "token")
	os.MkdirAll(private, 0o700)
	os.Symlink("private/exitdial", state)
	os.MkdirAll(conf, 0o700)
	os.WriteFile(token, []byte(testAgentCred+"\n"), 0o600)
	os.WriteFile(filepath.Join(conf, "checks.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(private, "remote-config.json"), []byte("{}"), 0o600)
	log := filepath.Join(dir, "systemctl.log")
	stub := filepath.Join(dir, "systemctl")
	os.WriteFile(stub, []byte("#!/bin/sh\necho \"$*\" >>"+log+"\n"), 0o755)
	var out bytes.Buffer
	hook := func(status string) int {
		t.Setenv("EXIT_STATUS", status)
		var errb bytes.Buffer
		out.Reset()
		return run([]string{"agent-hook", "--state", state, "--token", token, "--unit", "exitdial-agent.service",
			"--bin", filepath.Join(dir, "bin", "exitdial"), "--systemctl", stub}, &out, &errb)
	}
	// another exit code, or no marker: nothing happens
	if hook("1") != 0 || hook("79") != 0 || hook("80") != 0 || !fileExists(token) || out.Len() != 0 {
		t.Fatal("acted without a marker")
	}
	// a symlinked marker, or one of another owner, is not trusted
	os.Symlink(token, filepath.Join(private, removedFile))
	if hook("79"); fileExists(log) || !fileExists(token) || !strings.Contains(out.String(), "nothing done") {
		t.Fatal("acted on a symlinked marker")
	}
	os.Remove(filepath.Join(private, removedFile))
	os.WriteFile(filepath.Join(private, removedFile), []byte("/etc/passwd\n"), 0o600)
	realOwner := ownerOf
	ownerOf = func(fi os.FileInfo) (uint32, bool) {
		u, ok := realOwner(fi)
		if fi.Name() == removedFile {
			u++
		}
		return u, ok
	}
	if hook("79"); fileExists(log) || !fileExists(token) {
		t.Fatal("acted on a marker of another owner")
	}
	ownerOf = realOwner
	if hook("1"); fileExists(log) {
		t.Fatal("acted on another exit code")
	}
	// removal: token, unit, state directory; nothing else (the marker's content is never read as a path)
	if code := hook("79"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, _ := os.ReadFile(log)
	if fileExists(token) || fileExists(private) || fileExists(state) || !fileExists(filepath.Join(conf, "checks.json")) ||
		string(b) != "--no-block disable exitdial-agent.service\n" || strings.Count(out.String(), "\n") != 3 {
		t.Fatalf("token %v state %v, systemctl %q, log %q", fileExists(token), fileExists(private), b, out.String())
	}
	// idempotent: a second stop does nothing
	if hook("79") != 0 || out.Len() != 0 {
		t.Fatal("second run acted")
	}
	// unsafe paths are refused
	var errb bytes.Buffer
	for _, bad := range [][]string{{"--state", "/", "--token", token}, {"--state", state, "--token", "/"}, {"--state", "rel/dir", "--token", token}} {
		if run(append([]string{"agent-hook", "--unit", "x.service", "--bin", "/usr/local/bin/x"}, bad...), &out, &errb) != 2 {
			t.Errorf("accepted %v", bad)
		}
	}
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestUpdater(t *testing.T) {
	var logs bytes.Buffer
	now := time.Unix(1_765_000_000, 0)
	var staged []string
	stageErr := errors.New("down")
	newU := func(allowed, hook bool) *updater {
		u := newUpdater(t.TempDir(), "0.3.0", allowed, slog.New(slog.NewTextHandler(&logs, nil)), func() time.Time { return now })
		u.hook = hook
		u.stage = func(_ context.Context, _, v string) error { staged = append(staged, v); return stageErr }
		return u
	}
	latest := func(v string, auto bool) *remote.Config {
		return &remote.Config{Update: remote.Update{Auto: auto, Latest: &v}}
	}
	ctx := context.Background()
	u := newU(true, true)
	u.check(ctx, nil)
	u.check(ctx, latest("0.3.0", true))
	u.check(ctx, latest("0.2.9", true))
	if len(staged) != 0 {
		t.Fatal("staged a version that is not newer")
	}
	// a failure is retried only after updateRetry
	u.check(ctx, latest("0.3.1", true))
	now = now.Add(time.Hour)
	u.check(ctx, latest("0.3.1", true))
	if len(staged) != 1 || u.staged || !strings.Contains(logs.String(), "self-update failed") {
		t.Fatalf("staged %v\n%s", staged, logs.String())
	}
	now = now.Add(updateRetry)
	stageErr = nil
	u.check(ctx, latest("0.3.1", true))
	if len(staged) != 2 || !u.staged {
		t.Fatalf("staged %v", staged)
	}
	// not allowed: cabinet says no, --no-auto-update, or no installer hook: only a log line, once per version
	for _, c := range []struct {
		u    *updater
		auto bool
		want string
	}{
		{newU(true, true), false, "re-run the install command"},
		{newU(false, true), true, "--no-auto-update"},
		{newU(true, false), true, "re-run the install command"},
	} {
		logs.Reset()
		staged = nil
		c.u.check(ctx, latest("0.4.0", c.auto))
		c.u.check(ctx, latest("0.4.0", c.auto))
		if len(staged) != 0 || strings.Count(logs.String(), "a newer release is available") != 1 || !strings.Contains(logs.String(), c.want) {
			t.Errorf("staged %v\n%s", staged, logs.String())
		}
	}
}

func TestAgentHookUpdate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the hook installs Linux releases; it runs a staged shell script")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	update.TestKey(pub)
	t.Cleanup(func() { update.TestKey(nil) })
	allowRootOwner = true
	t.Cleanup(func() { allowRootOwner = false })
	dir := t.TempDir()
	state, bin := filepath.Join(dir, "state"), filepath.Join(dir, "bin", "exitdial")
	os.MkdirAll(filepath.Join(state, update.Dir), 0o700)
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, []byte("old"), 0o755)
	stage := func(v, says string) {
		b := []byte("#!/bin/sh\necho exitdial " + says + "\n")
		sums := []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(b), update.Asset()))
		os.MkdirAll(filepath.Join(state, update.Dir), 0o700)
		for name, c := range map[string][]byte{"exitdial": b, "checksums.txt": sums, "checksums.txt.sig": ed25519.Sign(priv, sums), "version": []byte(v + "\n")} {
			os.WriteFile(filepath.Join(state, update.Dir, name), c, 0o600)
		}
	}
	hook := func() string {
		t.Setenv("EXIT_STATUS", "80")
		var out, errb bytes.Buffer
		if code := run([]string{"agent-hook", "--state", state, "--token", filepath.Join(dir, "etc", "token"), "--unit", "exitdial-agent.service", "--bin", bin}, &out, &errb); code != 0 {
			t.Fatalf("exit %d: %s", code, errb.String())
		}
		if _, err := os.Stat(filepath.Join(state, update.Dir)); err == nil {
			t.Fatal("staged files left behind")
		}
		return out.String() + errb.String()
	}
	old := version
	version = "0.3.0"
	t.Cleanup(func() { version = old })
	// a staged binary that reports another version (an older signed release relabelled) is not installed
	stage("0.3.1", "0.2.0")
	if out := hook(); !strings.Contains(out, "does not report") {
		t.Fatal(out)
	}
	stage("0.2.9", "0.2.9")
	if out := hook(); !strings.Contains(out, "not newer") {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(bin); string(b) != "old" {
		t.Fatal("replaced by a refused update")
	}
	stage("0.3.1", "0.3.1")
	if out := hook(); !strings.Contains(out, "0.3.1 installed") {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(bin); !strings.Contains(string(b), "exitdial 0.3.1") {
		t.Fatal("not installed")
	}
	if b, _ := os.ReadFile(bin + ".prev"); string(b) != "old" {
		t.Fatal("previous binary not kept")
	}
	// a tampered staging is refused
	stage("0.3.2", "0.3.2")
	os.WriteFile(filepath.Join(state, update.Dir, "exitdial"), []byte("#!/bin/sh\necho exitdial 0.3.2 evil\n"), 0o600)
	if out := hook(); !strings.Contains(out, "refused") {
		t.Fatal(out)
	}
}
