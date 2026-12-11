package exporter

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

func TestWrite(t *testing.T) {
	s := &State{Exit: `fra-1`, Version: "0.3.0"}
	var b strings.Builder
	s.Write(&b)
	if !strings.Contains(b.String(), `runs_total{exit="fra-1"} 0`) || strings.Contains(b.String(), "service_status") {
		t.Fatalf("before the first run:\n%s", b.String())
	}

	doc := report.New("0.3.0", time.Unix(1765000000, 0), time.Second,
		report.IP{Address: "198.51.100.77", ASN: 64500, Org: "Example Org", Country: "NL"},
		[]check.Result{
			{ID: "netflix", Status: check.OK, Confidence: check.Confirmed, LatencyMs: 412, Detail: "Available 198.51.100.77"},
			{ID: "google", Status: check.Flagged, Confidence: check.Signal, LatencyMs: 90},
			{ID: "dazn", Status: check.Region, Confidence: check.Confirmed, Region: "NL"},
		})
	doc.Custom = []report.CustomResult{{Result: check.Result{ID: "panel", Status: check.Failed, Confidence: check.Signal}, Title: "Panel"}}
	s.Update(doc, nil, 3*time.Second, time.Unix(1765000100, 0))
	b.Reset()
	s.Write(&b)
	out := b.String()
	for _, want := range []string{
		`service_status{exit="fra-1",service="netflix"} 0`,
		`service_status{exit="fra-1",service="google"} 3`, // a challenge
		`service_status{exit="fra-1",service="dazn"} 2`,
		`service_status{exit="fra-1",service="custom:panel"} 5`,
		`service_confirmed{exit="fra-1",service="google"} 0`,
		`service_latency_seconds{exit="fra-1",service="netflix"} 0.412`,
		`last_run_success{exit="fra-1"} 1`,
		`last_success_timestamp_seconds{exit="fra-1"} 1765000100`,
		`build_info{version="0.3.0"} 1`,
		"# TYPE ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// never the address, the network or details; only exit, service (and version) as labels
	for _, leak := range []string{"198.51.100", "64500", "Example Org", "Available", "NL"} {
		if strings.Contains(out, leak) {
			t.Errorf("metrics contain %q", leak)
		}
	}
	labels := regexp.MustCompile(`[{,]([a-z_]+)=`)
	for _, m := range labels.FindAllStringSubmatch(out, -1) {
		if m[1] != "exit" && m[1] != "service" && m[1] != "version" {
			t.Errorf("label %q", m[1])
		}
	}
	// every sample line is name{labels} value
	sample := regexp.MustCompile(`^[a-z_]+(\{[^}]*\})? [0-9.]+$`)
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(l, "#") && !sample.MatchString(l) {
			t.Errorf("bad sample line %q", l)
		}
	}

	// a failed run keeps the last results and says so
	s.Update(report.Document{}, errors.New("no plan"), time.Second, time.Unix(1765000200, 0))
	b.Reset()
	s.Write(&b)
	out = b.String()
	if !strings.Contains(out, `last_run_success{exit="fra-1"} 0`) || !strings.Contains(out, `run_errors_total{exit="fra-1"} 1`) || !strings.Contains(out, `service="netflix"} 0`) {
		t.Fatalf("after a failure:\n%s", out)
	}
}

func TestEscapeAndHandler(t *testing.T) {
	if got := esc("a\"b\\c\nd"); got != `a\"b\\c\nd` {
		t.Fatalf("esc: %q", got)
	}
	s := &State{Exit: "x", Version: "1"}
	h := s.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != 405 {
		t.Fatalf("POST: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/other", nil))
	if rec.Code != 404 {
		t.Fatalf("other path: %d", rec.Code)
	}
}
