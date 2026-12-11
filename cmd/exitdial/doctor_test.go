package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/update"
)

// fakeDoctor puts doctor on the fake API and a fake machine: the newest release is this version, the clock is
// right, IPv4 only, this binary is the one on PATH, and no agent is installed. It returns the system to adjust.
func fakeDoctor(t *testing.T) *doctorSystem {
	t.Helper()
	newFakeAPI(t)
	exe, err := selfPath()
	if err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	oldSys, oldTemp := doctorSys, tempDir
	tempDir = func() string { return other } // the test binary is not "a temporary copy"
	dir := t.TempDir()
	doctorSys = doctorSystem{
		probe: func(context.Context) (update.ProbeResult, error) {
			return update.ProbeResult{Latest: version, ServerTime: time.Now().Truncate(time.Second), Took: 20 * time.Millisecond}, nil
		},
		family:     func(_ context.Context, f check.Family) bool { return f == check.IPv4 },
		lookPath:   func(string) (string, error) { return exe, nil },
		runVersion: func(context.Context, string) (string, error) { return version, nil },
		systemctl:  func(context.Context, ...string) (string, error) { return "", errors.New("no systemd") },
		readLink:   func(string) (string, error) { return "", errors.New("no") },
		isRoot:     func() bool { return false },
		goos:       "linux",
		unitPath:   filepath.Join(dir, "exitdial-agent.service"),
		tokenPath:  filepath.Join(dir, "token"),
		binPath:    filepath.Join(dir, "bin", "exitdial"),
		confDir:    dir,
		agentState: filepath.Join(dir, "state"),
	}
	t.Cleanup(func() { doctorSys, tempDir = oldSys, oldTemp })
	return &doctorSys
}

func runDoctorT(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(append([]string{"doctor"}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func wantAll(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
}

func TestDoctorHealthy(t *testing.T) {
	fakeDoctor(t)
	code, out, errb := runDoctorT()
	if code != 0 || errb != "" {
		t.Fatalf("exit %d, stderr %q\n%s", code, errb, out)
	}
	wantAll(t, out, "is the newest release", "answers (20 ms)", "the clock is right", "IPv4 works",
		"check plan verified: 2 built-in checks, all supported", "Nothing to fix.", "/app")
	for _, bad := range []string{"problem", "warning", "PATH"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q in a healthy run:\n%s", bad, out)
		}
	}
}

func TestDoctorFindsProblems(t *testing.T) {
	sys := fakeDoctor(t)
	sys.probe = func(context.Context) (update.ProbeResult, error) {
		return update.ProbeResult{Latest: "99.0.0", ServerTime: time.Now().Add(-25 * time.Minute), Took: 10 * time.Millisecond}, nil
	}
	sys.family = func(context.Context, check.Family) bool { return true }
	other := filepath.Join(t.TempDir(), brand.Name)
	sys.lookPath = func(string) (string, error) { return other, nil }
	os.WriteFile(other, []byte("x"), 0o755)
	sys.runVersion = func(context.Context, string) (string, error) { return "0.2.0", nil }
	t.Setenv("HTTPS_PROXY", "http://user:pa55word@proxy.example:3128")

	code, out, _ := runDoctorT()
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	wantAll(t, out,
		"exitdial 99.0.0 is out", "exitdial update  (doctor --fix does this)",
		"another copy, version 0.2.0",
		"proxy in HTTPS_PROXY (proxy.example:3128)",
		"the clock is 25 minutes ahead", "timedatectl set-ntp true",
		"IPv4 and IPv6 both work", "check -6",
		"1 problem, 2 warnings")
	if strings.Contains(out, "pa55word") {
		t.Fatalf("the proxy's password is printed:\n%s", out)
	}
}

func TestDoctorNoNetwork(t *testing.T) {
	sys := fakeDoctor(t)
	sys.probe = func(context.Context) (update.ProbeResult, error) {
		return update.ProbeResult{}, &url.Error{Op: "Get", URL: "https://exitdial.com/dl/latest/VERSION", Err: &net.DNSError{Err: "no such host", Name: "exitdial.com"}}
	}
	sys.family = func(context.Context, check.Family) bool { return false }
	code, out, _ := runDoctorT()
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	wantAll(t, out, "cannot reach exitdial.com: exitdial.com does not resolve (DNS)", "no connection to the internet on port 443")
}

func TestDoctorFixesDamagedPlanCache(t *testing.T) {
	fakeDoctor(t)
	dir := stateDir()
	os.MkdirAll(dir, 0o700)
	// the state directory is a test temp dir (0755 on Unix): make it private, so the damaged plan is the one fix
	os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "plan.json")
	os.WriteFile(path, []byte("not a plan"), 0o600)

	code, out, _ := runDoctorT()
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	wantAll(t, out, "the cached check plan is damaged", "replace it with a fresh plan  (doctor --fix does this)", "1 can be fixed for you: exitdial doctor --fix")

	code, out, _ = runDoctorT("--fix")
	if code != 0 || !strings.Contains(out, "Fixing\n  replace it with a fresh plan\n    done") {
		t.Fatalf("--fix: exit %d\n%s", code, out)
	}
	b, _ := os.ReadFile(path)
	if _, err := plan.Open(b, time.Now()); err != nil {
		t.Fatalf("the cache was not replaced with a verified plan: %v", err)
	}
	if _, out, _ = runDoctorT(); strings.Contains(out, "damaged") {
		t.Fatalf("still damaged after --fix:\n%s", out)
	}
}

func TestDoctorStateDirMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	fakeDoctor(t)
	dir := stateDir()
	os.MkdirAll(dir, 0o755)
	os.Chmod(dir, 0o755)
	_, out, _ := runDoctorT("--fix")
	wantAll(t, out, "can be read by other users (mode 0755)", "chmod 700")
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o after --fix", fi.Mode().Perm())
	}
}

func TestDoctorAgent(t *testing.T) {
	sys := fakeDoctor(t)
	os.WriteFile(sys.unitPath, []byte("[Service]\nExecStart=/usr/local/bin/exitdial agent --every 1h --token ed_secret\n"), 0o644)
	sys.systemctl = func(_ context.Context, args ...string) (string, error) {
		return "ActiveState=failed\nSubState=failed\nExecMainStatus=78\nUnitFileState=enabled\nMainPID=0\nNRestarts=0\n", nil
	}
	code, out, _ := runDoctorT("--json")
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	var doc struct {
		Findings []finding `json:"findings"`
		Summary  struct{ Problems int }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("--json is not JSON: %v\n%s", err, out)
	}
	wantAll(t, out, `"group": "agent"`, "the cloud rejected its token", "--enroll edk_KEY", "process list",
		"is missing, so the service cannot start", "sudo exitdial doctor")
	if strings.Contains(out, "/app") {
		t.Errorf("monitoring tip shown with an agent installed:\n%s", out)
	}
	if doc.Summary.Problems != 2 {
		t.Errorf("problems = %d, want 2", doc.Summary.Problems)
	}

	// running, as root, on a binary replaced since it started; the token file is too open
	sys.systemctl = func(_ context.Context, args ...string) (string, error) {
		if args[0] == "restart" {
			return "", nil
		}
		return "ActiveState=active\nSubState=running\nExecMainStatus=0\nUnitFileState=enabled\nMainPID=42\n", nil
	}
	sys.isRoot = func() bool { return true }
	sys.readLink = func(p string) (string, error) { return "/usr/local/bin/exitdial (deleted)", nil }
	os.WriteFile(sys.tokenPath, []byte("ed_x"), 0o644)
	os.WriteFile(sys.unitPath, []byte("[Service]\nExecStart=/usr/local/bin/exitdial agent --every 1h\n"), 0o644)
	_, out, _ = runDoctorT()
	wantAll(t, out, "the agent service is running", "the file has been replaced since", "systemctl restart exitdial-agent  (doctor --fix does this)")
	if runtime.GOOS != "windows" {
		wantAll(t, out, "can be read by other users")
	}
	if strings.Contains(out, "readable by root only") {
		t.Errorf("root note shown to root:\n%s", out)
	}
}

func TestDoctorRules(t *testing.T) {
	fakeDoctor(t)
	dir := t.TempDir()
	good := filepath.Join(dir, "checks.yaml")
	os.WriteFile(good, []byte("version: 1\nchecks:\n  - id: a\n    title: A\n    request:\n      url: https://api.example.com/\n      headers: {X-Key: \"${env:EXITDIAL_RULE_DOCTOR_UNSET}\"}\n"), 0o600)
	_, out, _ := runDoctorT("--rules", good)
	wantAll(t, out, "1 custom checks, all valid", "EXITDIAL_RULE_DOCTOR_UNSET is not set here, so these checks fail: a")

	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("version: 1\nchecks:\n  - id: a\n    title: A\n    request: {url: \"http://a.example.com/\"}\n"), 0o600)
	code, out, _ := runDoctorT("--rules", bad)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	wantAll(t, out, "exitdial rules check "+shellQuote(bad)+" explains each check")
}

func TestDoctorBadArgs(t *testing.T) {
	fakeDoctor(t)
	if code, _, errb := runDoctorT("now"); code != 2 || !strings.Contains(errb, "unexpected argument") {
		t.Fatalf("exit %d %q", code, errb)
	}
	if code, out, _ := runDoctorT("-h"); code != 0 || !strings.Contains(out, "Usage: exitdial doctor") {
		t.Fatalf("-h: %d %q", code, out)
	}
}

func TestNetCause(t *testing.T) {
	wrap := func(err error) error { return &url.Error{Op: "Get", URL: "https://exitdial.com/", Err: err} }
	for _, c := range []struct {
		err  error
		want string
	}{
		{wrap(&net.DNSError{Err: "no such host", Name: "exitdial.com"}), "does not resolve"},
		{wrap(x509.UnknownAuthorityError{}), "intercepts HTTPS"},
		{wrap(errors.New("proxyconnect tcp: dial tcp 10.0.0.1:3128: connect: connection refused")), "proxy in HTTPS_PROXY"},
		{wrap(context.DeadlineExceeded), "no answer in time"},
		{wrap(errors.New("dial tcp 203.0.113.9:443: connect: connection refused")), "refused"},
		{errors.New("https://exitdial.com/dl/latest/VERSION: HTTP 503"), "answered with an error (HTTP 503)"},
	} {
		if text, _ := netCause(c.err, "exitdial.com"); !strings.Contains(text, c.want) {
			t.Errorf("%v: %q, want %q", c.err, text, c.want)
		}
	}
}
