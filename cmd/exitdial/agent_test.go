package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "tok")
	os.WriteFile(f, []byte("ed_fromfile_123\n"), 0o600)
	cred := t.TempDir()
	os.WriteFile(filepath.Join(cred, "token"), []byte("ed_fromcred_123"), 0o600)
	t.Setenv(TokenEnv, "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")

	if tok, src, err := readToken("ed_flag_12345", f); err != nil || tok != "ed_flag_12345" || src != "--token" {
		t.Errorf("flag: %q %q %v", tok, src, err)
	}
	if tok, _, err := readToken("", f); err != nil || tok != "ed_fromfile_123" {
		t.Errorf("file: %q %v", tok, err)
	}
	t.Setenv(TokenEnv, "ed_fromenv_123")
	if tok, _, err := readToken("", ""); err != nil || tok != "ed_fromenv_123" {
		t.Errorf("env: %q %v", tok, err)
	}
	t.Setenv(TokenEnv, "")
	t.Setenv("CREDENTIALS_DIRECTORY", cred)
	if tok, src, err := readToken("", ""); err != nil || tok != "ed_fromcred_123" || src != "systemd credential" {
		t.Errorf("credential: %q %q %v", tok, src, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, _, err := readToken("", ""); err == nil {
		t.Error("no token accepted")
	}
	if _, _, err := readToken("short", ""); err == nil || strings.Contains(err.Error(), "short") {
		t.Errorf("bad token: %v", err)
	}
}

func TestAgentDryRun(t *testing.T) {
	t.Setenv(TokenEnv, "ed_good_token")
	var out, errb bytes.Buffer
	if code := run([]string{"agent", "--every", "15m", "--dry-run"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "every 15m0s") || strings.Contains(out.String(), "ed_good_token") {
		t.Fatalf("dry run: %d %q %q", code, out.String(), errb.String())
	}
}

func TestAgentBadArgs(t *testing.T) {
	newFakeAPI(t) // if a case were accepted, it would talk to the fake, never the real service
	t.Setenv(TokenEnv, "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"agent"}, // no token
		{"agent", "--token", "ed_good_token", "--every", "1m"},
		{"agent", "--token", "ed_good_token", "-4", "-6"},
		{"agent", "--token", "ed_good_token", "--only", "Not An Id!"},
		{"agent", "--token", "ed_good_token", "extra"},
		{"agent", "--token", "bad", "--dry-run"},
		{"agent", "--token", "ed_good_token", "--label", "fra 1", "--dry-run"},
		{"agent", "--token", "ed_good_token", "--label", "x2345678901234567890123456789012345678901", "--dry-run"},
	} {
		errb.Reset()
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: code %d (%s)", args, code, errb.String())
		}
	}
}

// TestAgentOnceEndToEnd runs `agent --once` against a fake cloud on 127.0.0.1.
// The services answer in-process (checkTransport), so nothing reaches the network.
func TestAgentOnceEndToEnd(t *testing.T) {
	f := newFakeAPI(t)
	tf := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tf, []byte(f.token), 0o600)

	var out, errb bytes.Buffer
	t.Setenv("EXITDIAL_LABEL", "fra-1")
	code := run([]string{"agent", "--once", "--token-file", tf, "--timeout", "2s"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errb.String())
	}
	d := f.posted
	if d == nil || d.Schema != report.Schema || d.IP.ASN != 31898 || len(d.Results) != 2 || d.Label != "fra-1" {
		t.Fatalf("posted %+v", d)
	}
	got := map[string]check.Status{}
	for _, r := range d.Results {
		got[r.ID] = r.Status
		if r.Confidence == "" {
			t.Errorf("%s without confidence", r.ID)
		}
	}
	if got["netflix"] != check.OK || got["dazn"] != check.Flagged {
		t.Fatalf("statuses %v", got)
	}
	// classify got the observations over the agent token, for the address whoami saw
	if len(f.classified) != 1 || f.classified[0].IP != "203.0.113.7" || f.classAuth[0] != "Bearer "+f.token+"|" {
		t.Fatalf("classify calls %+v auth %v", f.classified, f.classAuth)
	}
	if o := f.classified[0].Services[1].Steps["start"]; o == nil || o.Status != 403 {
		t.Fatalf("dazn observation %+v", f.classified[0].Services[1])
	}
	logs := out.String()
	for _, s := range []string{"agent started", "run done", "posted"} {
		if !strings.Contains(logs, s) {
			t.Errorf("log lacks %q:\n%s", s, logs)
		}
	}
	if strings.Contains(logs, f.token) || strings.Contains(errb.String(), f.token) {
		t.Error("token leaked into the logs")
	}
	// every request of the plan is in the audit log of the state directory
	audit, err := os.ReadFile(filepath.Join(os.Getenv("EXITDIAL_STATE_DIR"), "audit.log"))
	if err != nil || !strings.Contains(string(audit), "https://www.netflix.com/title/80018499") || !strings.Contains(string(audit), "https://startup.core.indazn.com/") {
		t.Fatalf("audit log %q %v", audit, err)
	}

	// an outage of classify: nothing is posted, the run fails (and is retried by the agent loop)
	f.classifyStatus = 503
	f.posted = nil
	clock := time.Now()
	agentClock.Now = func() time.Time { return clock }
	agentClock.Sleep = func(_ context.Context, d time.Duration) error { clock = clock.Add(d); return nil }
	t.Cleanup(func() { agentClock.Now, agentClock.Sleep = nil, nil })
	out.Reset()
	f.mu.Lock()
	hits, asked := f.netflixHits, len(f.classified)
	f.mu.Unlock()
	if code := run([]string{"agent", "--once", "--token-file", tf, "--timeout", "2s"}, &out, &errb); code == 0 || f.posted != nil {
		t.Fatalf("classify outage: exit %d posted %v\n%s", code, f.posted != nil, out.String())
	}
	if !strings.Contains(out.String(), "not classified") {
		t.Errorf("no reason logged:\n%s", out.String())
	}
	// the retries ask classify again with the observations already made: the services are requested once
	f.mu.Lock()
	hits, asked = f.netflixHits-hits, len(f.classified)-asked
	f.mu.Unlock()
	if asked < 2 || hits != 1 {
		t.Errorf("classify outage: %d classify attempts, %d sweeps of the services (want several and 1)\n%s", asked, hits, out.String())
	}
	f.classifyStatus = 0

	// A rejected token ends with exit 78, which the systemd unit does not restart.
	t.Setenv(TokenEnv, "ed_wrong_token_x")
	out.Reset()
	if code := run([]string{"agent", "--once", "--only", "netflix", "--timeout", "2s"}, &out, &errb); code != exitBadToken {
		t.Fatalf("bad token: exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "rejected") {
		t.Errorf("no reason logged:\n%s", out.String())
	}
}

func TestCustomRulesFlags(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "checks.json")
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(good, []byte(`{"version":1,"checks":[{"id":"a","title":"A","request":{"url":"https://api.example.com/"}}]}`), 0o600)
	_ = os.WriteFile(bad, []byte(`{"version":1,"checks":[{"id":"a","title":"A","request":{"url":"https://192.168.1.1/"}}]}`), 0o600)
	t.Setenv(TokenEnv, "ed_good_token_123456")
	t.Setenv("CREDENTIALS_DIRECTORY", "")

	var out, errb bytes.Buffer
	if code := run([]string{"agent", "--rules", good, "--dry-run"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "1 custom checks") {
		t.Fatalf("good rules: %d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"agent", "--rules", bad, "--dry-run"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "not an IP address") {
		t.Fatalf("bad rules (agent): %d %q", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"check", "--rules", bad}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "checks[0].request.url") {
		t.Fatalf("bad rules (check): %d %q", code, errb.String())
	}
	// the systemd credential "rules" is used when --rules is not given
	cred := t.TempDir()
	_ = os.WriteFile(filepath.Join(cred, "rules"), []byte(`{"version":1,"checks":[{"id":"a","title":"A","request":{"url":"https://api.example.com/"}},{"id":"b","title":"B","request":{"url":"https://api.example.com/"}}]}`), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", cred)
	_ = os.WriteFile(filepath.Join(cred, "token"), []byte("ed_good_token_123456"), 0o600)
	out.Reset()
	if code := run([]string{"agent", "--dry-run"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "2 custom checks") {
		t.Fatalf("credential rules: %d %q", code, out.String())
	}
}

func TestRulesCommands(t *testing.T) {
	dir := t.TempDir()
	y := filepath.Join(dir, "checks.yaml")
	_ = os.WriteFile(y, []byte("version: 1\nchecks:\n  - id: a\n    title: A\n    request:\n      url: https://api.example.com/\n      headers: {X-Key: \"${env:EXITDIAL_RULE_TEST_UNSET_KEY}\"}\n    match:\n      - when: {status: [\"5xx\"]}\n        then: failed\n"), 0o600)
	bad := filepath.Join(dir, "bad.yml")
	_ = os.WriteFile(bad, []byte("version: 1\nchecks:\n  - id: a\n    title: A\n    request: {url: \"https://10.0.0.1/\"}\n  - id: b\n    title: B\n    request: {url: \"http://b.example.com/\"}\n"), 0o600)

	var out, errb bytes.Buffer
	if code := run([]string{"rules", "check", y}, &out, &errb); code != 0 {
		t.Fatalf("rules check: %d %q", code, errb.String())
	}
	for _, s := range []string{"valid YAML, 1 custom checks", "GET https://api.example.com/", "rule 1: if status 5xx -> failed", "EXITDIAL_RULE_TEST_UNSET_KEY is not set"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("rules check output lacks %q:\n%s", s, out.String())
		}
	}
	out.Reset()
	if code := run([]string{"rules", "check", bad}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "\n  checks[1].request.url: must start with https://") {
		t.Fatalf("bad rules: %d %q", code, errb.String())
	}
	errb.Reset()
	// flags after FILE; an id not in the file is an error before any request is made
	if code := run([]string{"rules", "test", y, "--once", "--only", "nope"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "not in") {
		t.Fatalf("rules test --only: %d %q", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"rules", "test"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "needs a FILE") {
		t.Fatalf("rules test without file: %d %q", code, errb.String())
	}
}
