package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

func TestVersionAndList(t *testing.T) {
	newFakeAPI(t)
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "exitdial ") {
		t.Fatalf("version: %d %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"list"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "netflix") {
		t.Fatalf("list: %d %q", code, out.String())
	}
}

func TestBadArgs(t *testing.T) {
	newFakeAPI(t)
	var out, errb bytes.Buffer
	for _, args := range [][]string{{}, {"nope"}, {"check", "-4", "-6"}, {"check", "--only", "doesnotexist"}} {
		errb.Reset()
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: code %d, want 2 (%s)", args, code, errb.String())
		}
	}
}

func TestCheckJSONMasksByDefault(t *testing.T) {
	doc := report.New("0.2.0", time.Now(), time.Second,
		report.IP{Address: "198.51.100.77", ASN: 64500, Country: "NL"},
		[]check.Result{{ID: "reddit", Status: check.Flagged, Detail: "Blocked: 198.51.100.77"}})
	var masked, full bytes.Buffer
	writeJSON(&masked, doc, false)
	if strings.Contains(masked.String(), "198.51.100.77") || !strings.Contains(masked.String(), `"address": "198.51.100.x"`) {
		t.Fatalf("--json leaks or does not mask: %s", masked.String())
	}
	writeJSON(&full, doc, true)
	if !strings.Contains(full.String(), `"address": "198.51.100.77"`) {
		t.Fatalf("--json --show-ip does not show the address: %s", full.String())
	}
	// printing must not change what --share uploads: the API needs the full address to verify the origin
	if doc.IP.Address != "198.51.100.77" || doc.Results[0].Detail != "Blocked: 198.51.100.77" {
		t.Fatalf("writeJSON modified the document: %+v", doc)
	}
}

func TestFamilyThroughProxyIsRefused(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	if proxyConflict(check.IPv6) != "" {
		t.Fatal("refused without a proxy")
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
	if proxyConflict(check.Auto) != "" {
		t.Fatal("auto family refused")
	}
	if !strings.Contains(proxyConflict(check.IPv4), "HTTPS_PROXY") {
		t.Fatal("-4 through a proxy accepted")
	}
	var out, errb strings.Builder
	if code := run([]string{"check", "-4", "--only", "netflix"}, &out, &errb); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestPlainHTTPAPIIsRefused(t *testing.T) {
	t.Setenv(brand.APIEnv, "http://exitdial.example")
	var out, errb strings.Builder
	if code := run([]string{"check", "--only", "netflix"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "https://") {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
}

func TestCheckEndToEnd(t *testing.T) {
	f := newFakeAPI(t)
	var out, errb bytes.Buffer
	if code := run([]string{"check", "--json", "--timeout", "2s"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errb.String())
	}
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Results) != 2 || doc.Results[0].Status != check.OK || doc.Results[0].Region != "DE" || doc.Results[1].Status != check.Flagged {
		t.Fatalf("results %+v", doc.Results)
	}
	// classify went with the install key whoami handed out, which is kept for the next run
	if len(f.classAuth) != 1 || f.classAuth[0] != "|ik1.0123456789abcdef01.0123456789abcdef" {
		t.Fatalf("classify auth %v", f.classAuth)
	}
	if b, err := os.ReadFile(filepath.Join(os.Getenv(brand.StateDirEnv), "install-key")); err != nil || !strings.HasPrefix(string(b), "ik1.") {
		t.Fatalf("install key not stored: %q %v", b, err)
	}

	// the table, and the cached plan: a second run does not fetch it again
	out.Reset()
	if code := run([]string{"check", "--only", "netflix", "--no-color", "--timeout", "2s"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Netflix") || strings.Contains(out.String(), "DAZN") || f.plans != 1 {
		t.Fatalf("plans fetched %d, table:\n%s", f.plans, out.String())
	}

	// classify down: every built-in check is unknown, exit 1
	f.classifyStatus = 503
	out.Reset()
	errb.Reset()
	if code := run([]string{"check", "--json", "--timeout", "2s"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "could not be classified") {
		t.Fatalf("outage: exit %d %q", code, errb.String())
	}
	json.Unmarshal(out.Bytes(), &doc)
	for _, r := range doc.Results {
		if r.Status != check.Unknown {
			t.Errorf("%s = %s during an outage", r.ID, r.Status)
		}
	}
}

func TestPlanCommand(t *testing.T) {
	newFakeAPI(t)
	var out, errb bytes.Buffer
	if code := run([]string{"plan", "--show"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d %q", code, errb.String())
	}
	for _, s := range []string{"plan test", "netflix", "GET https://www.netflix.com/title/80018499", "GET https://startup.core.indazn.com/misl/v5/Startup"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("plan --show lacks %q:\n%s", s, out.String())
		}
	}
	out.Reset()
	if code := run([]string{"plan", "--hosts"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "www.netflix.com\n") {
		t.Fatalf("plan --hosts: %d %q", code, out.String())
	}
	if code := run([]string{"plan"}, &out, &errb); code != 2 {
		t.Fatalf("plan without a flag: %d", code)
	}
}

func TestNoPlanNoBuiltins(t *testing.T) {
	f := newFakeAPI(t)
	f.srv.Close() // the service is unreachable and nothing is cached
	var out, errb bytes.Buffer
	if code := run([]string{"check"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "check plan") {
		t.Fatalf("exit %d %q", code, errb.String())
	}
}

func TestCheckExpect(t *testing.T) {
	f := newFakeAPI(t)
	run1 := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"check", "--no-color", "--timeout", "2s"}, args...), &out, &errb)
		return code, out.String(), errb.String()
	}
	// demo@1 runs only Netflix, which answers: pass
	code, out, _ := run1("--expect", "demo@1")
	if code != 0 || !strings.Contains(out, "Expect demo@1: PASS (exit 0)") || strings.Contains(out, "DAZN") {
		t.Fatalf("demo@1: %d\n%s", code, out)
	}
	// the newest version also wants DAZN, which refuses: fail
	code, out, _ = run1("--expect", "demo")
	if code != 3 || !strings.Contains(out, "Expect demo@2: FAIL (exit 3)") || !strings.Contains(out, "FAIL  dazn") || !strings.Contains(out, "(want ok, partial)") {
		t.Fatalf("demo: %d\n%s", code, out)
	}
	// an unknown version or name stops before any request
	if code, _, errb := run1("--expect", "demo@7"); code != 2 || !strings.Contains(errb, "demo@1, demo@2") {
		t.Fatalf("demo@7: %d %q", code, errb)
	}
	// --json keeps stdout a document; the verdict goes to stderr
	code, out, errb := run1("--json", "--expect", "demo@1")
	var doc report.Document
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || !strings.Contains(errb, "PASS") {
		t.Fatalf("--json: %d %q %q", code, out, errb)
	}
	// a file profile: a service the plan does not have is "not checked", so the run is inconclusive
	pf := filepath.Join(t.TempDir(), "host.yaml")
	os.WriteFile(pf, []byte("profile: 1\nname: host\nversion: 1\nexpect:\n  netflix: [ok]\n  hulu: [ok]\n"), 0o600)
	code, out, errb = run1("--expect", pf)
	if code != 4 || !strings.Contains(out, "??    hulu             not checked") || !strings.Contains(errb, "not in the current check plan: hulu") {
		t.Fatalf("file: %d\n%s\n%s", code, out, errb)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"profile":1,"name":"x","version":1,"expect":{"netflix":["works"]}}`), 0o600)
	if code, _, errb := run1("--expect", bad); code != 2 || !strings.Contains(errb, "not a status") {
		t.Fatalf("bad file: %d %q", code, errb)
	}
	// classify down: nothing could be judged
	f.classifyStatus = 503
	if code, out, _ := run1("--expect", "demo@1"); code != 4 || !strings.Contains(out, "INCONCLUSIVE") {
		t.Fatalf("outage: %d\n%s", code, out)
	}
	f.classifyStatus = 0

	var lo, le bytes.Buffer
	if code := run([]string{"list", "--profiles"}, &lo, &le); code != 0 || !strings.Contains(lo.String(), "demo@1") || !strings.Contains(lo.String(), "dazn             ok, partial") {
		t.Fatalf("list --profiles: %d %q", code, lo.String())
	}
}

func TestExporter(t *testing.T) {
	newFakeAPI(t)
	ctx, cancel := context.WithCancel(context.Background())
	addr := make(chan string, 1)
	oldCtx, oldHook := exporterContext, exporterListening
	exporterContext = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	exporterListening = func(a string) { addr <- a }
	t.Cleanup(func() { exporterContext, exporterListening = oldCtx, oldHook })

	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"exporter", "--listen", "127.0.0.1:0", "--label", "fra-1", "--timeout", "2s"}, &out, &errb)
	}()
	var a string
	select {
	case a = <-addr:
	case code := <-done:
		t.Fatalf("exited %d: %s %s", code, out.String(), errb.String())
	case <-time.After(10 * time.Second):
		t.Fatal("not listening")
	}
	if !strings.HasPrefix(a, "127.0.0.1:") {
		t.Fatalf("listening on %s", a)
	}
	// wait for the first run
	var body string
	for i := 0; i < 100; i++ {
		resp, err := http.Get("http://" + a + "/metrics")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body = string(b)
			if strings.Contains(body, "service_status") {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, want := range []string{`exitdial_service_status{exit="fra-1",service="netflix"} 0`, `exitdial_service_status{exit="fra-1",service="dazn"} 4`, `exitdial_last_run_success{exit="fra-1"} 1`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
	if strings.Contains(body, "203.0.113") || strings.Contains(body, "Oracle") {
		t.Errorf("address or network in the metrics:\n%s", body)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
}

func TestExporterBadArgs(t *testing.T) {
	newFakeAPI(t)
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"exporter", "--every", "1m"},
		{"exporter", "--label", "fra 1"},
		{"exporter", "--listen", "nope"},
		{"exporter", "--only", "Bad Id"},
		{"exporter", "-4", "-6"},
		{"exporter", "extra"},
	} {
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}
