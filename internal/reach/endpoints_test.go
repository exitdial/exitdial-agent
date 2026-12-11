package reach

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"exitdial.com/checker/internal/api"
)

var testSelf = netip.MustParseAddr("193.0.0.5")

func mustReq(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("bad test JSON: %v", err)
	}
	return m
}

func TestValidateEndpointRequest(t *testing.T) {
	probes50 := `[{"country":"DE","limit":20},{"country":"NL","limit":20},{"country":"US","limit":11}]`
	cases := []struct {
		name   string
		kind   string
		target string
		self   netip.Addr
		req    string
		probes int // 0 = must fail
	}{
		{"exit ping on itself", "exit", "193.0.0.5", testSelf,
			`{"type":"ping","target":"193.0.0.5","locations":[{"country":"DE"}],"measurementOptions":{"packets":3,"protocol":"TCP","port":8443}}`, 1},
		{"exit http on itself", "exit", "193.0.0.5", testSelf,
			`{"type":"http","target":"193.0.0.5","locations":[{"country":"DE","limit":2},{"country":"NL"}],"measurementOptions":{"protocol":"HTTPS","port":8443}}`, 3},
		{"exit dns through its own resolver", "exit", "193.0.0.5", testSelf,
			`{"type":"dns","target":"k3v9q2abcdefghij.probe.exitdial.com","locations":[{"country":"RU"}],"measurementOptions":{"query":{"type":"TXT"},"resolver":"193.0.0.5","port":8053,"protocol":"UDP"}}`, 1},
		{"exit dns, name with a trailing dot and upper case", "exit", "193.0.0.5", testSelf,
			`{"type":"dns","target":"K3V9Q2ABCDEFGHIJ.PROBE.exitdial.com.","locations":[{"country":"RU"}],"measurementOptions":{"query":{"type":"TXT"},"resolver":"193.0.0.5"}}`, 1},
		{"exit ping on a foreign target", "exit", "193.0.0.5", testSelf,
			`{"type":"ping","target":"193.0.0.6","locations":[{"country":"DE"}]}`, 0},
		{"exit endpoint that is not this exit", "exit", "193.0.0.6", testSelf,
			`{"type":"ping","target":"193.0.0.6","locations":[{"country":"DE"}]}`, 0},
		{"exit dns through a foreign resolver", "exit", "193.0.0.5", testSelf,
			`{"type":"dns","target":"k3v9q2abcdefghij.probe.exitdial.com","locations":[{"country":"RU"}],"measurementOptions":{"resolver":"193.0.0.6"}}`, 0},
		{"exit dns name outside the zone", "exit", "193.0.0.5", testSelf,
			`{"type":"dns","target":"example.org","locations":[{"country":"RU"}],"measurementOptions":{"resolver":"193.0.0.5"}}`, 0},
		{"exit dns zone itself", "exit", "193.0.0.5", testSelf,
			`{"type":"dns","target":"probe.exitdial.com","locations":[{"country":"RU"}],"measurementOptions":{"resolver":"193.0.0.5"}}`, 0},
		{"host http", "host", "example.org", testSelf,
			`{"type":"http","target":"example.org","locations":[{"country":"DE"}],"measurementOptions":{"protocol":"HTTPS","port":443,"request":{"method":"GET","path":"/"}}}`, 1},
		{"host dns with the probe's own resolver", "host", "example.org", testSelf,
			`{"type":"dns","target":"example.org","locations":[{"country":"DE"}],"measurementOptions":{"query":{"type":"A"}}}`, 1},
		{"host target differs from the endpoint", "host", "example.org", testSelf,
			`{"type":"http","target":"example.com","locations":[{"country":"DE"}]}`, 0},
		{"host request aimed at an IP literal", "host", "example.org", testSelf,
			`{"type":"ping","target":"203.0.113.9","locations":[{"country":"DE"}]}`, 0},
		{"host endpoint that is an IP literal", "host", "198.51.100.9", testSelf,
			`{"type":"ping","target":"198.51.100.9","locations":[{"country":"DE"}]}`, 0},
		{"host dns with a chosen resolver", "host", "example.org", testSelf,
			`{"type":"dns","target":"example.org","locations":[{"country":"DE"}],"measurementOptions":{"resolver":"193.0.0.6"}}`, 0},
		{"location string reuses a measurement", "host", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":"abcdef12345678"}`, 0},
		{"location is not an object", "host", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":["DE"]}`, 0},
		{"no locations", "host", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":[]}`, 0},
		{"over 50 probes", "host", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":` + probes50 + `}`, 0},
		{"exactly 50 probes", "host", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":[{"country":"DE","limit":25},{"country":"NL","limit":25}]}`, 50},
		{"limit of zero", "host", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":[{"country":"DE","limit":0}]}`, 0},
		{"limit that is not a whole number", "host", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":[{"country":"DE","limit":1.5}]}`, 0},
		{"type traceroute", "host", "example.org", testSelf,
			`{"type":"mtr","target":"example.org","locations":[{"country":"DE"}]}`, 0},
		{"private address as this exit", "exit", "10.0.0.1", netip.MustParseAddr("10.0.0.1"),
			`{"type":"ping","target":"10.0.0.1","locations":[{"country":"DE"}]}`, 0},
		{"unknown kind", "tunnel", "example.org", testSelf,
			`{"type":"ping","target":"example.org","locations":[{"country":"DE"}]}`, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, err := ValidateEndpointRequest(c.kind, c.target, c.self, mustReq(t, c.req))
			if c.probes == 0 {
				if err == nil {
					t.Fatalf("accepted with %d probes", n)
				}
				return
			}
			if err != nil || n != c.probes {
				t.Fatalf("probes %d, err %v; want %d", n, err, c.probes)
			}
		})
	}
}

// gpFake is a Globalping stand-in: it records every created request and answers each measurement as finished.
type gpFake struct {
	mu      sync.Mutex
	bodies  []map[string]any
	raws    []json.RawMessage
	fail    string // a target that gets HTTP 500 on create
	created atomic.Int32
}

func (g *gpFake) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/measurements":
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			g.mu.Lock()
			g.bodies = append(g.bodies, m)
			g.raws = append(g.raws, b)
			g.mu.Unlock()
			if g.fail != "" && m["target"] == g.fail {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			n := g.created.Add(1)
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"id":"gpmeas%04d"}`, n)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/measurements/"):
			fmt.Fprintf(w, `{"id":%q,"status":"finished","target":"193.0.0.5","results":[]}`, strings.TrimPrefix(r.URL.Path, "/measurements/"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func noSleep(context.Context, time.Duration) error { return nil }

func rawReq(t *testing.T, s string) json.RawMessage {
	t.Helper()
	if !json.Valid([]byte(s)) {
		t.Fatalf("bad test JSON")
	}
	return json.RawMessage(s)
}

func TestRunEndpoints(t *testing.T) {
	const exitPing = `{"type":"ping","target":"193.0.0.5","locations":[{"country":"DE"}],"measurementOptions":{"packets":3,"protocol":"TCP","port":8443},"inProgressUpdates":false}`
	const exitCut = `{"type":"http","target":"193.0.0.5","locations":[{"country":"NL","limit":2}],"measurementOptions":{"protocol":"HTTPS","port":8443,"request":{"method":"GET","path":"/.well-known/exitdial/cut"}},"inProgressUpdates":false}`
	const exitUDP = `{"type":"dns","target":"abcdefghijklmnop.probe.exitdial.com","locations":[{"country":"RU"}],"measurementOptions":{"query":{"type":"TXT"},"resolver":"193.0.0.5","port":8053,"protocol":"UDP"},"inProgressUpdates":false}`
	const hostDNS = `{"type":"dns","target":"example.org","locations":[{"country":"DE"}],"measurementOptions":{"query":{"type":"A"}}}`
	const foreign = `{"type":"ping","target":"193.0.0.6","locations":[{"country":"DE"}]}`

	eps := []api.ReachEndpoint{
		{ID: 17, Kind: "exit", Target: "193.0.0.5", Checks: []api.ReachEndpointCheck{
			{Check: "tcp", Request: rawReq(t, exitPing)},
			{Check: "cut", Request: rawReq(t, exitCut)},
			{Check: "udp", Request: rawReq(t, exitUDP)},
		}},
		{ID: 18, Kind: "host", Target: "example.org", Checks: []api.ReachEndpointCheck{
			{Check: "tcp", Request: rawReq(t, foreign)}, // a foreign target: refused, never sent
			{Check: "dns", Request: rawReq(t, hostDNS)},
		}},
	}

	t.Run("runs, uploads per endpoint, sends the requests verbatim", func(t *testing.T) {
		gp := &gpFake{}
		srv := gp.server(t)
		var uploads []api.ReachEndpointsUpload
		var logs strings.Builder
		sum, err := RunEndpoints(context.Background(), EndpointRun{
			Self: testSelf, Budget: 100,
			Globalping: Globalping{Base: srv.URL, Sleep: noSleep},
			Upload: func(_ context.Context, u api.ReachEndpointsUpload) (api.ReachEndpointsResponse, error) {
				uploads = append(uploads, u)
				return api.ReachEndpointsResponse{Accepted: []string{"x"}, Notes: []string{"note one"}}, nil
			},
			Log: slog.New(slog.NewTextHandler(&logs, nil)),
		}, eps)
		if err != nil {
			t.Fatal(err)
		}
		if sum.Measured != 4 || sum.Skipped != 1 || sum.Uploaded != 2 || sum.Probes != 5 {
			t.Fatalf("summary %+v\n%s", sum, logs.String())
		}
		if len(uploads) != 2 || uploads[0].Endpoint != 17 || len(uploads[0].Runs) != 3 || uploads[1].Endpoint != 18 || len(uploads[1].Runs) != 1 {
			t.Fatalf("uploads %+v", uploads)
		}
		if uploads[0].Schema != 1 || uploads[0].IP.Address != "193.0.0.5" || uploads[0].Runs[0].Provider != "globalping" || uploads[0].Runs[0].Check != "tcp" {
			t.Fatalf("upload fields %+v", uploads[0])
		}
		if !strings.Contains(logs.String(), "note one") {
			t.Errorf("notes not logged:\n%s", logs.String())
		}
		// the sent bodies are the service's requests, unchanged
		want := []string{exitPing, exitCut, exitUDP, hostDNS}
		if len(gp.raws) != len(want) {
			t.Fatalf("sent %d requests, want %d", len(gp.raws), len(want))
		}
		for i, w := range want {
			var a, b any
			_ = json.Unmarshal([]byte(w), &a)
			_ = json.Unmarshal(gp.raws[i], &b)
			if !reflect.DeepEqual(a, b) {
				t.Errorf("request %d changed: %s", i, gp.raws[i])
			}
		}
	})

	t.Run("the budget skips the checks that would go over it", func(t *testing.T) {
		gp := &gpFake{}
		srv := gp.server(t)
		var uploads int
		sum, err := RunEndpoints(context.Background(), EndpointRun{
			Self: testSelf, Budget: 2, // tcp 1 + cut 2 = 3 > 2, so cut is skipped; udp 1 fits
			Globalping: Globalping{Base: srv.URL, Sleep: noSleep},
			Upload: func(context.Context, api.ReachEndpointsUpload) (api.ReachEndpointsResponse, error) {
				uploads++
				return api.ReachEndpointsResponse{}, nil
			},
		}, eps[:1])
		if err != nil {
			t.Fatal(err)
		}
		if sum.Measured != 2 || sum.Skipped != 1 || sum.Probes != 2 || uploads != 1 {
			t.Fatalf("summary %+v uploads %d", sum, uploads)
		}
	})

	t.Run("a failed create skips only that check", func(t *testing.T) {
		gp := &gpFake{fail: "193.0.0.5"}
		srv := gp.server(t)
		var got api.ReachEndpointsUpload
		sum, err := RunEndpoints(context.Background(), EndpointRun{
			Self: testSelf, Budget: 100,
			Globalping: Globalping{Base: srv.URL, Sleep: noSleep},
			Upload: func(_ context.Context, u api.ReachEndpointsUpload) (api.ReachEndpointsResponse, error) {
				got = u
				return api.ReachEndpointsResponse{}, nil
			},
		}, eps[:1])
		if err != nil {
			t.Fatal(err)
		}
		// the tcp and cut checks target the exit, which fails; the udp check (its own probe name) still runs
		if sum.Measured != 1 || sum.Skipped != 2 || sum.Uploaded != 1 || len(got.Runs) != 1 || got.Runs[0].Check != "udp" {
			t.Fatalf("summary %+v upload %+v", sum, got)
		}
	})

	t.Run("a cancelled context stops the run", func(t *testing.T) {
		gp := &gpFake{}
		srv := gp.server(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := RunEndpoints(ctx, EndpointRun{Self: testSelf, Budget: 100, Globalping: Globalping{Base: srv.URL, Sleep: noSleep}}, eps)
		if err == nil || gp.created.Load() != 0 {
			t.Fatalf("err %v, created %d", err, gp.created.Load())
		}
	})
}

func TestEndpointCheckRules(t *testing.T) {
	// a check name that the kind does not offer, or a type that does not match the check, is skipped
	ep := api.ReachEndpoint{ID: 1, Kind: "host", Target: "example.org"}
	for _, c := range []api.ReachEndpointCheck{
		{Check: "cut", Request: rawReq(t, `{"type":"http","target":"example.org","locations":[{"country":"DE"}]}`)},
		{Check: "dns", Request: rawReq(t, `{"type":"ping","target":"example.org","locations":[{"country":"DE"}]}`)},
		{Check: "tcp", Request: rawReq(t, `null`)},
	} {
		if _, err := validateCheck(ep, c, testSelf); err == nil {
			t.Errorf("%s accepted", c.Check)
		}
	}
}

func TestGlobalpingCreateWaitGeneric(t *testing.T) {
	var polls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Write([]byte(`{"id":"abcDEF123456"}`))
			return
		}
		polls++
		st := "in-progress"
		if polls >= 3 {
			st = "finished"
		}
		fmt.Fprintf(w, `{"id":"abcDEF123456","status":%q,"target":"x"}`, st)
	}))
	defer srv.Close()
	g := Globalping{Base: srv.URL, Sleep: noSleep}
	id, err := g.Create(context.Background(), map[string]any{"type": "dns"})
	if err != nil || id != "abcDEF123456" {
		t.Fatalf("create %q %v", id, err)
	}
	m, err := g.Wait(context.Background(), id)
	if err != nil || m.Status != "finished" || polls != 3 {
		t.Fatalf("wait %+v %v polls %d", m, err, polls)
	}
	if _, err := g.Wait(context.Background(), "../etc"); err == nil {
		t.Fatal("a bad id was polled")
	}
}
