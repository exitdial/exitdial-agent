package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/reach"
)

var errReset = syscall.ECONNRESET

// fakeReach points reachability at loopback: two countries of anchors whose HTTP answers come from a local
// server, TLS from a local TLS server, and CN "cut" (reset) every time. Nothing reaches the network.
func fakeReach(t *testing.T) {
	t.Helper()
	targets := []reach.Target{
		{CC: "NL", Host: "nl-a.anchors.atlas.ripe.net", IP: "193.0.0.10", ASN: 1},
		{CC: "CN", Host: "cn-a.anchors.atlas.ripe.net", IP: "193.0.0.20", ASN: 2},
	}
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(tlsSrv.Close)
	anch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"anchor":%q}`, r.Host)
	}))
	t.Cleanup(anch.Close)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(addr)
		if host == "193.0.0.20" {
			return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", errReset)}
		}
		var d net.Dialer
		if port == "443" {
			return d.DialContext(ctx, "tcp", tlsSrv.Listener.Addr().String())
		}
		return d.DialContext(ctx, "tcp", anch.Listener.Addr().String())
	}
	reachTesting.Targets = targets
	reachTesting.Prober = &reach.Prober{Dial: dial, Timeout: 2 * time.Second}
	t.Cleanup(func() { reachTesting.Targets, reachTesting.Prober, reachTesting.Globalping = nil, nil, nil })
}

func TestReachCommand(t *testing.T) {
	fakeReach(t)
	var out, errb bytes.Buffer
	// a preview: off unless asked for
	if code := run([]string{"reach"}, &out, &errb); code != 2 || !strings.Contains(errb.String(), ReachPreviewEnv) {
		t.Fatalf("without %s: exit %d (%s)", ReachPreviewEnv, code, errb.String())
	}
	t.Setenv(ReachPreviewEnv, "1")
	if code := run([]string{"reach"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	s := out.String()
	if !strings.Contains(s, "From this server into each country: 1 of 2 countries answer") || !strings.Contains(s, "CN  interfered") {
		t.Fatalf("output:\n%s", s)
	}
	out.Reset()
	if code := run([]string{"reach", "--json", "--countries", "NL"}, &out, &errb); code != 0 {
		t.Fatalf("json exit %d: %s", code, errb.String())
	}
	var j struct {
		Outbound []reach.Country `json:"outbound"`
	}
	if err := json.Unmarshal(out.Bytes(), &j); err != nil || len(j.Outbound) != 1 || j.Outbound[0].Verdict != reach.Reachable {
		t.Fatalf("json %s %v", out.String(), err)
	}
	if code := run([]string{"reach", "--per-country", "9"}, &out, &errb); code != 2 {
		t.Fatalf("bad --per-country: exit %d", code)
	}
}

func TestAgentReachFlags(t *testing.T) {
	newFakeAPI(t)
	var out, errb bytes.Buffer
	for _, args := range [][]string{
		{"agent", "--token", "ed_good_token", "--reach-inbound", "--dry-run"},
		{"agent", "--token", "ed_good_token", "--reach", "--reach-every", "10m", "--dry-run"},
		{"agent", "--token", "ed_good_token", "--reach-v2", "--dry-run"},
	} {
		errb.Reset()
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d (%s)", args, code, errb.String())
		}
	}
}

// The agent with --once --reach: the ordinary run, then one reachability upload for this exit.
func TestAgentOnceReach(t *testing.T) {
	f := newFakeAPI(t)
	fakeReach(t)
	var mu sync.Mutex
	var got api.ReachUpload
	var auth string
	f.srv.Config.Handler.(*http.ServeMux).HandleFunc("/api/v1/reach/status", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"outbound":{"enabled":true,"everySec":21600},"inbound":{"enabled":false,"reason":"not included in this plan"}}`))
	})
	f.srv.Config.Handler.(*http.ServeMux).HandleFunc("/api/v1/reach", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.Write([]byte(`{"accepted":{"outbound":true,"inbound":false},"changes":0,"notes":[]}`))
	})
	tf := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tf, []byte(f.token), 0o600)
	var out, errb bytes.Buffer
	if code := run([]string{"agent", "--once", "--token-file", tf, "--timeout", "2s", "--reach"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errb.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if auth != "Bearer "+f.token || got.Schema != 1 || got.IP.Address != "203.0.113.7" || got.Outbound == nil || got.Inbound != nil {
		t.Fatalf("upload %+v auth %q\n%s", got, auth, out.String())
	}
	if !strings.Contains(out.String(), "reach: posted") {
		t.Errorf("log:\n%s", out.String())
	}
}

// Inbound: the measurement targets this server's own address only, and only its id is uploaded.
func TestReachOnceInbound(t *testing.T) {
	fakeReach(t)
	var mu sync.Mutex
	var created map[string]any
	gp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&created)
			w.WriteHeader(202)
			w.Write([]byte(`{"id":"meas0000000001"}`))
			return
		}
		w.Write([]byte(`{"id":"meas0000000001","type":"ping","status":"finished","target":"193.0.0.5","results":[{"probe":{"country":"DE"},"result":{"status":"finished","stats":{"total":3,"rcv":3}}}]}`))
	}))
	defer gp.Close()
	reachTesting.Globalping = &reach.Globalping{Base: gp.URL, Sleep: func(context.Context, time.Duration) error { return nil }}
	var up api.ReachUpload
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/whoami":
			w.Write([]byte(`{"address":"193.0.0.5","version":4}`))
		case "/api/v1/reach/status":
			w.Write([]byte(`{"outbound":{"enabled":true},"inbound":{"enabled":true}}`))
		case "/api/v1/reach":
			_ = json.NewDecoder(r.Body).Decode(&up)
			w.Write([]byte(`{"accepted":{"outbound":true,"inbound":true},"changes":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer cloud.Close()
	var logs bytes.Buffer
	reachOnce(context.Background(), reachConfig{Inbound: true, Token: "ed_tok", API: api.New(cloud.URL, version, check.IPv4), Log: slog.New(slog.NewTextHandler(&logs, nil))})
	mu.Lock()
	defer mu.Unlock()
	if created["target"] != "193.0.0.5" || created["type"] != "ping" {
		t.Fatalf("measurement request %v", created)
	}
	if up.Inbound == nil || up.Inbound.ID != "meas0000000001" || up.Inbound.Provider != "globalping" || up.Outbound == nil {
		t.Fatalf("upload %+v\n%s", up, logs.String())
	}
}

// --reach-v2: the signed list from the cloud is used and cached, countries carry per-network detail, and a host
// without IPv6 skips the IPv6 run quietly.
func TestReachOnceV2(t *testing.T) {
	fakeReach(t)
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	plan.TestKey("reach-cmd", priv.Public().(ed25519.PublicKey))
	targets := []reach.Target{
		{CC: "NL", Host: "nl-a.anchors.atlas.ripe.net", IP: "193.0.0.10", ASN: 1},
		{CC: "CN", Host: "cn-a.anchors.atlas.ripe.net", IP: "193.0.0.20", ASN: 2},
		{CC: "CN", Host: "cn-b.anchors.atlas.ripe.net", IP: "193.0.0.21", ASN: 3},
	}
	for i := 0; len(targets) < reach.MinListTargets; i++ {
		targets = append(targets, reach.Target{CC: fmt.Sprintf("Q%c", 'A'+i%26), Host: fmt.Sprintf("q%d.anchors.atlas.ripe.net", i), IP: fmt.Sprintf("193.0.1.%d", i+1), ASN: 100 + i})
	}
	now := time.Now()
	payload, _ := json.Marshal(reach.TargetList{Kind: reach.TargetsKind, V: 1, Generated: now.Unix() - 60, Expires: now.Unix() + 86400, Targets: targets})
	signed, err := plan.SealPayload(payload, "reach-cmd", priv)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var up struct {
		IP       api.ReachIP `json:"ip"`
		Outbound struct {
			Countries []reach.Country `json:"countries"`
		} `json:"outbound"`
	}
	listAsked := 0
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/whoami":
			w.Write([]byte(`{"address":"193.0.0.5","version":4}`))
		case "/api/v1/reach/targets":
			listAsked++
			w.Write(signed)
		case "/api/v1/reach/status":
			w.Write([]byte(`{"outbound":{"enabled":true},"inbound":{"enabled":true}}`))
		case "/api/v1/reach":
			_ = json.NewDecoder(r.Body).Decode(&up)
			w.Write([]byte(`{"accepted":{"outbound":true,"inbound":false},"changes":0}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer cloud.Close()
	dir := t.TempDir()
	var logs bytes.Buffer
	rc := reachConfig{Countries: "NL,CN", Token: "ed_tok", V2: true, Dir: dir, API: reachClient(cloud.URL, "ed_tok", check.IPv4), API6: reachClient(cloud.URL, "ed_tok", check.IPv6), Log: slog.New(slog.NewTextHandler(&logs, nil))}
	reachOnce(context.Background(), rc)
	mu.Lock()
	defer mu.Unlock()
	if listAsked != 1 {
		t.Fatalf("list asked %d times\n%s", listAsked, logs.String())
	}
	if _, err := os.Stat(filepath.Join(dir, reach.TargetsCacheFile)); err != nil {
		t.Fatal("list not cached")
	}
	var cn *reach.Country
	for i := range up.Outbound.Countries {
		if up.Outbound.Countries[i].CC == "CN" {
			cn = &up.Outbound.Countries[i]
		}
	}
	if up.IP.Address != "193.0.0.5" || cn == nil || len(cn.Nets) != 2 || cn.Nets[0].ASN != 2 || cn.Nets[1].ASN != 3 {
		t.Fatalf("upload %+v\n%s", up, logs.String())
	}
	if !strings.Contains(logs.String(), "IPv6 skipped") {
		t.Errorf("log:\n%s", logs.String())
	}
}

// The service says what may run: with outbound switched off and inbound not opted in, nothing is probed, no
// address goes to Globalping and nothing is uploaded.
func TestReachStatusGates(t *testing.T) {
	var dials, gpCalls, uploads int
	var mu sync.Mutex
	reachTesting.Prober = &reach.Prober{Dial: func(context.Context, string, string) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		return nil, context.DeadlineExceeded
	}}
	gp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); gpCalls++; mu.Unlock() }))
	defer gp.Close()
	reachTesting.Globalping = &reach.Globalping{Base: gp.URL}
	t.Cleanup(func() { reachTesting.Prober, reachTesting.Globalping = nil, nil })
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/whoami":
			w.Write([]byte(`{"address":"193.0.0.5","version":4}`))
		case "/api/v1/reach/status":
			w.Write([]byte(`{"outbound":{"enabled":false,"reason":"outbound reachability is not switched on on this service yet"},"inbound":{"enabled":false,"reason":"not switched on for this exit"}}`))
		case "/api/v1/reach":
			mu.Lock()
			uploads++
			mu.Unlock()
		default:
			http.NotFound(w, r)
		}
	}))
	defer cloud.Close()
	var logs bytes.Buffer
	reachOnce(context.Background(), reachConfig{Inbound: true, Token: "ed_tok", API: api.New(cloud.URL, version, check.IPv4), Log: slog.New(slog.NewTextHandler(&logs, nil))})
	mu.Lock()
	defer mu.Unlock()
	if dials != 0 || gpCalls != 0 || uploads != 0 {
		t.Fatalf("dials %d, globalping %d, uploads %d", dials, gpCalls, uploads)
	}
	if !strings.Contains(logs.String(), "not switched on on this service") || !strings.Contains(logs.String(), "not switched on for this exit") {
		t.Errorf("log:\n%s", logs.String())
	}
}
