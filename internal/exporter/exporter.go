// Package exporter keeps the latest run and renders it in the Prometheus text format (version 0.0.4) for
// `exitdial exporter`. Labels are the exit label and the service id only: never an address, an ASN or a detail.
package exporter

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

// StatusCodes are the values of the status gauge: higher is worse.
var StatusCodes = map[string]int{"ok": 0, "partial": 1, "region": 2, "challenge": 3, "flagged": 4, "failed": 5, "unknown": 6}

// statusLegend is the HELP text's key to the codes, in code order.
const statusLegend = "0 ok, 1 partial, 2 region, 3 challenge, 4 flagged, 5 failed, 6 unknown"

// State is what the exporter serves; safe for concurrent use.
type State struct {
	Exit    string
	Version string

	mu          sync.Mutex
	doc         *report.Document
	runs        int
	errors      int
	lastRun     time.Time
	lastOK      time.Time
	lastSuccess bool
	duration    time.Duration
}

// Update records a finished run: doc is used only when err is nil (a failed run keeps the last results).
func (s *State) Update(doc report.Document, err error, took time.Duration, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs++
	s.lastRun = at
	s.duration = took
	s.lastSuccess = err == nil
	if err != nil {
		s.errors++
		return
	}
	s.doc = &doc
	s.lastOK = at
}

func prefix() string {
	return strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(brand.Name)) + "_"
}

// esc escapes a label value.
func esc(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func word(r check.Result) string {
	if r.IsChallenge() {
		return "challenge"
	}
	return string(r.Status)
}

type row struct {
	service string
	r       check.Result
}

// Write renders the metrics.
func (s *State) Write(w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := prefix()
	exit := esc(s.Exit)
	b := &strings.Builder{}
	metric := func(name, typ, help string) {
		fmt.Fprintf(b, "# HELP %s%s %s\n# TYPE %s%s %s\n", p, name, help, p, name, typ)
	}
	metric("build_info", "gauge", "The checker version.")
	fmt.Fprintf(b, "%sbuild_info{version=\"%s\"} 1\n", p, esc(s.Version))
	metric("runs_total", "counter", "Runs since the exporter started.")
	fmt.Fprintf(b, "%sruns_total{exit=\"%s\"} %d\n", p, exit, s.runs)
	metric("run_errors_total", "counter", "Runs that failed (no address, no plan, classification unavailable).")
	fmt.Fprintf(b, "%srun_errors_total{exit=\"%s\"} %d\n", p, exit, s.errors)
	if s.runs > 0 {
		metric("last_run_success", "gauge", "1 if the latest run succeeded; after a failure the service metrics are those of the last good run.")
		fmt.Fprintf(b, "%slast_run_success{exit=\"%s\"} %d\n", p, exit, b2i(s.lastSuccess))
		metric("last_run_timestamp_seconds", "gauge", "When the latest run ended (Unix time).")
		fmt.Fprintf(b, "%slast_run_timestamp_seconds{exit=\"%s\"} %d\n", p, exit, s.lastRun.Unix())
		metric("last_run_duration_seconds", "gauge", "How long the latest run took.")
		fmt.Fprintf(b, "%slast_run_duration_seconds{exit=\"%s\"} %.3f\n", p, exit, s.duration.Seconds())
	}
	if s.doc != nil {
		metric("last_success_timestamp_seconds", "gauge", "When the run behind the service metrics ended (Unix time).")
		fmt.Fprintf(b, "%slast_success_timestamp_seconds{exit=\"%s\"} %d\n", p, exit, s.lastOK.Unix())
		var rows []row
		for _, r := range s.doc.Results {
			rows = append(rows, row{r.ID, r})
		}
		for _, r := range s.doc.Custom {
			rows = append(rows, row{"custom:" + r.ID, r.Result})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].service < rows[j].service })
		metric("service_status", "gauge", "Status of the service from this exit: "+statusLegend+".")
		for _, x := range rows {
			fmt.Fprintf(b, "%sservice_status{exit=\"%s\",service=\"%s\"} %d\n", p, exit, esc(x.service), StatusCodes[word(x.r)])
		}
		metric("service_confirmed", "gauge", "1 if the status is confirmed by the service's own answer, 0 if it is inferred (a signal).")
		for _, x := range rows {
			fmt.Fprintf(b, "%sservice_confirmed{exit=\"%s\",service=\"%s\"} %d\n", p, exit, esc(x.service), b2i(x.r.Confidence == check.Confirmed))
		}
		metric("service_latency_seconds", "gauge", "How long the service's check took.")
		for _, x := range rows {
			fmt.Fprintf(b, "%sservice_latency_seconds{exit=\"%s\",service=\"%s\"} %.3f\n", p, exit, esc(x.service), float64(x.r.LatencyMs)/1000)
		}
	}
	io.WriteString(w, b.String())
}

func b2i(v bool) int {
	if v {
		return 1
	}
	return 0
}

// Handler serves /metrics (and a one-line pointer at /).
func (s *State) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		s.Write(w)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, brand.Name+" exporter: metrics at /metrics\n")
	})
	return mux
}
