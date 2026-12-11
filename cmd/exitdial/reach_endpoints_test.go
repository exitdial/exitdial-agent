package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/reach"
)

func TestParseResponderSpec(t *testing.T) {
	cases := []struct {
		in       string
		tcp, udp int
		bad      bool
	}{
		{"", 0, 0, false},
		{"tcp:8443", 8443, 0, false},
		{"udp:8053", 0, 8053, false},
		{"tcp:8443,udp:8053", 8443, 8053, false},
		{"udp:53,tcp:443", 443, 53, false},
		{"tcp:1", 1, 0, false},
		{"tcp:65535,udp:65535", 65535, 65535, false},
		{"tcp:0", 0, 0, true},
		{"tcp:65536", 0, 0, true},
		{"udp:70000", 0, 0, true},
		{"tcp:-1", 0, 0, true},
		{"tcp:+80", 0, 0, true},
		{"tcp:80x", 0, 0, true},
		{"http:80", 0, 0, true},
		{"tcp", 0, 0, true},
		{"tcp:8443,", 0, 0, true},
		{"tcp:8443,tcp:9443", 0, 0, true},
		{"tcp:8443 udp:8053", 0, 0, true},
	}
	for _, c := range cases {
		tcp, udp, err := parseResponderSpec(c.in)
		if c.bad {
			if err == nil {
				t.Errorf("%q accepted", c.in)
			}
			continue
		}
		if err != nil || tcp != c.tcp || udp != c.udp {
			t.Errorf("%q: got %d %d %v", c.in, tcp, udp, err)
		}
	}
}

func TestAgentReachEndpointsFlags(t *testing.T) {
	newFakeAPI(t)
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"agent", "--token", "ed_good_token", "--reach-responder", "tcp:8443", "--dry-run"},                   // needs --reach-endpoints
		{"agent", "--token", "ed_good_token", "--reach-endpoints", "--reach-responder", "tcp:0", "--dry-run"}, // bad port
		{"agent", "--token", "ed_good_token", "--reach-endpoints", "--reach-responder", "smtp:25", "--dry-run"},
	} {
		errb.Reset()
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d (%s)", args, code, errb.String())
		}
	}
	errb.Reset()
	if code := run([]string{"agent", "--token", "ed_good_token", "--reach-endpoints", "--reach-responder", "tcp:8443,udp:8053", "--dry-run"}, &out, &errb); code != 0 {
		t.Errorf("valid flags: exit %d (%s)", code, errb.String())
	}
}

const epTestNonce = "k3v9q2wz7mxb5ntc"

// endpointsCloud is the service's endpoints routes: one exit endpoint (tcp, cut) and one host endpoint (dns).
func endpointsCloud(t *testing.T, status int, uploads *[]api.ReachEndpointsUpload, mu *sync.Mutex) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"address":"193.0.0.5","version":4,"asn":1,"country":"DE"}`))
	})
	mux.HandleFunc("/api/v1/reach/endpoints", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.Header.Get("Authorization") != "Bearer ed_tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if status != 0 {
				w.WriteHeader(status)
				w.Write([]byte(`{"error":"not_found"}`))
				return
			}
			fmt.Fprintf(w, `{"nonce":%q,"budget":100,"endpoints":[
{"id":17,"kind":"exit","target":"193.0.0.5","checks":[
 {"check":"tcp","request":{"type":"ping","target":"193.0.0.5","locations":[{"country":"DE"}],"measurementOptions":{"packets":3,"protocol":"TCP","port":8443},"inProgressUpdates":false}},
 {"check":"cut","request":{"type":"http","target":"193.0.0.5","locations":[{"country":"NL"}],"measurementOptions":{"protocol":"HTTPS","port":8443,"request":{"method":"GET","path":"/.well-known/exitdial/cut"}},"inProgressUpdates":false}}]},
{"id":18,"kind":"host","target":"example.org","checks":[
 {"check":"dns","request":{"type":"dns","target":"example.org","locations":[{"country":"DE"}],"measurementOptions":{"query":{"type":"A"}},"inProgressUpdates":false}}]}]}`, epTestNonce)
			return
		}
		var u api.ReachEndpointsUpload
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &u)
		mu.Lock()
		*uploads = append(*uploads, u)
		mu.Unlock()
		w.Write([]byte(`{"accepted":["tcp"],"changes":0,"notes":["note from the service"]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// fakeGlobalping answers every measurement as finished and records the requests it got.
func fakeGlobalping(t *testing.T) (*httptest.Server, *[]map[string]any, *sync.Mutex) {
	var mu sync.Mutex
	var bodies []map[string]any
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			bodies = append(bodies, b)
			n++
			w.WriteHeader(202)
			fmt.Fprintf(w, `{"id":"epmeas%04d"}`, n)
			return
		}
		fmt.Fprintf(w, `{"id":%q,"status":"finished","target":"193.0.0.5","results":[]}`, strings.TrimPrefix(r.URL.Path, "/measurements/"))
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies, &mu
}

func noSleepClock(context.Context, time.Duration) error { return nil }

// The endpoints run without a responder: the cut check (which needs one here) is skipped, the rest is measured and
// uploaded per endpoint.
func TestReachEndpointsOnceNoResponder(t *testing.T) {
	var umu sync.Mutex
	var uploads []api.ReachEndpointsUpload
	cloud := endpointsCloud(t, 0, &uploads, &umu)
	gp, bodies, gmu := fakeGlobalping(t)
	reachTesting.Globalping = &reach.Globalping{Base: gp.URL, Sleep: noSleepClock}
	t.Cleanup(func() { reachTesting.Globalping = nil })

	var logs bytes.Buffer
	rc := reachEndpointsConfig{Token: "ed_tok", API: api.New(cloud.URL, version, check.IPv4), Log: slog.New(slog.NewTextHandler(&logs, nil)), Once: true, Sleep: noSleepClock}
	if err := reachEndpointsOnce(context.Background(), rc); err != nil {
		t.Fatalf("%v\n%s", err, logs.String())
	}
	gmu.Lock()
	sent := len(*bodies)
	gmu.Unlock()
	umu.Lock()
	defer umu.Unlock()
	if sent != 2 || len(uploads) != 2 {
		t.Fatalf("sent %d requests, %d uploads\n%s", sent, len(uploads), logs.String())
	}
	if uploads[0].Endpoint != 17 || len(uploads[0].Runs) != 1 || uploads[0].Runs[0].Check != "tcp" || uploads[0].Runs[0].ID != "epmeas0001" {
		t.Errorf("exit upload %+v", uploads[0])
	}
	if uploads[1].Endpoint != 18 || uploads[1].Runs[0].Check != "dns" || uploads[1].IP.Address != "193.0.0.5" || uploads[1].Schema != 1 {
		t.Errorf("host upload %+v", uploads[1])
	}
	if !strings.Contains(logs.String(), "no --reach-responder") || !strings.Contains(logs.String(), "note from the service") {
		t.Errorf("log:\n%s", logs.String())
	}
}

// With a responder, the cut check runs as well, and the endpoint's nonce is set on it.
func TestReachEndpointsOnceWithResponder(t *testing.T) {
	var umu sync.Mutex
	var uploads []api.ReachEndpointsUpload
	cloud := endpointsCloud(t, 0, &uploads, &umu)
	gp, _, _ := fakeGlobalping(t)
	reachTesting.Globalping = &reach.Globalping{Base: gp.URL, Sleep: noSleepClock}
	t.Cleanup(func() { reachTesting.Globalping = nil })
	resp, err := reach.NewResponder()
	if err != nil {
		t.Fatal(err)
	}
	rc := reachEndpointsConfig{Token: "ed_tok", API: api.New(cloud.URL, version, check.IPv4), Responder: resp, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Once: true, Sleep: noSleepClock}
	if err := reachEndpointsOnce(context.Background(), rc); err != nil {
		t.Fatal(err)
	}
	umu.Lock()
	defer umu.Unlock()
	if len(uploads) != 2 || len(uploads[0].Runs) != 2 || uploads[0].Runs[1].Check != "cut" {
		t.Fatalf("uploads %+v", uploads)
	}
}

// A service with the feature off answers 404: the run reports it as such, and the loop logs it once and waits.
func TestReachEndpointsOffOnService(t *testing.T) {
	var umu sync.Mutex
	var uploads []api.ReachEndpointsUpload
	cloud := endpointsCloud(t, http.StatusNotFound, &uploads, &umu)
	var logs bytes.Buffer
	rc := reachEndpointsConfig{Token: "ed_tok", API: api.New(cloud.URL, version, check.IPv4), Log: slog.New(slog.NewTextHandler(&logs, nil)), Once: true, Sleep: noSleepClock}
	err := reachEndpointsOnce(context.Background(), rc)
	var apiErr *api.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("want a 404 error, got %v", err)
	}
	reachEndpointsLoop(context.Background(), rc)
	if n := strings.Count(logs.String(), "not available on the service"); n != 1 {
		t.Fatalf("logged %d times\n%s", n, logs.String())
	}
}

func TestWithoutResponderChecks(t *testing.T) {
	eps := []api.ReachEndpoint{
		{ID: 1, Kind: "exit", Checks: []api.ReachEndpointCheck{{Check: "tcp"}, {Check: "cut"}, {Check: "udp"}}},
		{ID: 2, Kind: "exit", Checks: []api.ReachEndpointCheck{{Check: "cut"}}},
		{ID: 3, Kind: "host", Checks: []api.ReachEndpointCheck{{Check: "dns"}}},
	}
	var logs bytes.Buffer
	got := withoutResponderChecks(eps, slog.New(slog.NewTextHandler(&logs, nil)))
	if len(got) != 2 || got[0].ID != 1 || len(got[0].Checks) != 1 || got[0].Checks[0].Check != "tcp" || got[1].ID != 3 {
		t.Fatalf("got %+v", got)
	}
}
