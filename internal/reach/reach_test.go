package reach

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestEmbeddedTargets(t *testing.T) {
	ts, err := Targets()
	if err != nil {
		t.Fatal(err)
	}
	by := map[string][]Target{}
	for _, x := range ts {
		by[x.CC] = append(by[x.CC], x)
	}
	if len(by) < 60 {
		t.Fatalf("only %d countries in targets.json", len(by))
	}
	for cc, l := range by {
		if len(l) > 3 {
			t.Errorf("%s: %d targets, at most 3", cc, len(l))
		}
		asns := map[int]bool{}
		for _, x := range l {
			if asns[x.ASN] {
				t.Errorf("%s: two targets in AS%d", cc, x.ASN)
			}
			asns[x.ASN] = true
		}
	}
	for _, cc := range ControlCountries {
		if len(by[cc]) == 0 {
			t.Errorf("control country %s has no target", cc)
		}
	}
}

func TestTargetValid(t *testing.T) {
	ok := Target{CC: "DE", Host: "de-fra-as1.anchors.atlas.ripe.net", IP: "193.0.0.1", ASN: 1}
	if why := ok.Valid(); why != "" {
		t.Fatal(why)
	}
	for _, bad := range []Target{
		{CC: "DE", Host: "example.com", IP: "193.0.0.1"},
		{CC: "DE", Host: "x.anchors.atlas.ripe.net", IP: "10.0.0.1"},
		{CC: "DE", Host: "x.anchors.atlas.ripe.net", IP: "127.0.0.1"},
		{CC: "DE", Host: "x.anchors.atlas.ripe.net", IP: "100.64.1.1"},
		{CC: "DE", Host: "x.anchors.atlas.ripe.net", IP: "2001:4860::1"},
		{CC: "de", Host: "x.anchors.atlas.ripe.net", IP: "193.0.0.1"},
	} {
		if bad.Valid() == "" {
			t.Errorf("%+v passed", bad)
		}
	}
	if _, err := parseTargets([]byte(`{"targets":[{"cc":"DE","host":"x.anchors.atlas.ripe.net","ip":"192.168.1.1","asn":1}]}`)); err == nil {
		t.Fatal("a private target in the list must fail the build")
	}
	sel := Select([]Target{ok, ok, ok, {CC: "CN", Host: ok.Host, IP: ok.IP}}, []string{"de"}, 2)
	if len(sel) != 2 || sel[0].CC != "DE" {
		t.Fatalf("Select: %+v", sel)
	}
}

// ---------- probe, with an injected dialer onto loopback servers ----------

type fakeNet struct {
	tls443 string // address of a TLS listener, "" = refuse
	http80 string // address of an HTTP-ish listener, "" = refuse
	err443 error  // returned instead of dialing
	err80  error
}

func (f fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	switch {
	case strings.HasSuffix(addr, ":443"):
		if f.err443 != nil {
			return nil, f.err443
		}
		return d.DialContext(ctx, "tcp", f.tls443)
	case strings.HasSuffix(addr, ":80"):
		if f.err80 != nil {
			return nil, f.err80
		}
		return d.DialContext(ctx, "tcp", f.http80)
	}
	return nil, errors.New("unexpected port " + addr)
}

// listen serves each connection with h on 127.0.0.1 only.
func listen(t *testing.T, h func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); h(c) }()
		}
	}()
	return l.Addr().String()
}

func tlsServer(t *testing.T) string {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func httpAnswer(body string, status int) func(net.Conn) {
	return func(c net.Conn) {
		buf := make([]byte, 1024)
		_, _ = c.Read(buf)
		fmt.Fprintf(c, "HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
	}
}

var anchor = Target{CC: "DE", Host: "de-fra-as1.anchors.atlas.ripe.net", IP: "193.0.0.1", ASN: 1}

func TestProbeOutcomes(t *testing.T) {
	good := listen(t, httpAnswer(`{"anchor":"de-fra-as1.anchors.atlas.ripe.net","client":"x","payload":""}`, 200))
	block := listen(t, httpAnswer(`<html>Access to this resource is restricted</html>`, 200))
	other := listen(t, httpAnswer(`{"anchor":"someone-else.anchors.atlas.ripe.net"}`, 200))
	cut := listen(t, func(c net.Conn) { buf := make([]byte, 64); _, _ = c.Read(buf) }) // reads, then closes
	tlsOK := tlsServer(t)
	notTLS := listen(t, func(c net.Conn) {
		buf := make([]byte, 512)
		_, _ = c.Read(buf) // the ClientHello, then a plain-text answer
		_, _ = io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\nhello")
		time.Sleep(50 * time.Millisecond)
	})
	timeout := context.DeadlineExceeded

	cases := []struct {
		name string
		net  fakeNet
		want TargetResult
	}{
		{"answers as itself", fakeNet{tls443: tlsOK, http80: good}, TargetResult{TCP: OK, TLS: OK, HTTP: OK, Verdict: OK}},
		{"a block page on 80", fakeNet{tls443: tlsOK, http80: block}, TargetResult{TCP: OK, TLS: OK, HTTP: Tampered, Verdict: Tampered}},
		{"another anchor's answer", fakeNet{tls443: tlsOK, http80: other}, TargetResult{TCP: OK, TLS: OK, HTTP: Tampered, Verdict: Tampered}},
		{"cut after the hello", fakeNet{tls443: cut, http80: good}, TargetResult{TCP: OK, TLS: Reset, HTTP: OK, Verdict: Reset}},
		{"not TLS on 443", fakeNet{tls443: notTLS, http80: good}, TargetResult{TCP: OK, TLS: Tampered, HTTP: OK, Verdict: Tampered}},
		{"refused", fakeNet{err443: syscall.ECONNREFUSED, err80: syscall.ECONNREFUSED}, TargetResult{TCP: Refused, TLS: Skipped, HTTP: Refused, Verdict: Refused}},
		{"silence", fakeNet{err443: timeout, err80: timeout}, TargetResult{TCP: Timeout, TLS: Skipped, HTTP: Timeout, Verdict: Timeout}},
		{"no route", fakeNet{err443: syscall.EHOSTUNREACH, err80: syscall.ENETUNREACH}, TargetResult{TCP: NoRoute, TLS: Skipped, HTTP: NoRoute, Verdict: NoRoute}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Prober{Dial: c.net.dial, Timeout: 2 * time.Second}
			r := p.Probe(context.Background(), anchor)
			r.RTTms = 0
			c.want.CC, c.want.Host, c.want.ASN = anchor.CC, anchor.Host, anchor.ASN
			if r != c.want {
				t.Fatalf("got %+v\nwant %+v", r, c.want)
			}
		})
	}
}

func TestProbeNeverDialsAnInvalidTarget(t *testing.T) {
	var dialed atomic.Int32
	p := Prober{Dial: func(context.Context, string, string) (net.Conn, error) { dialed.Add(1); return nil, errors.New("no") }}
	r := p.Probe(context.Background(), Target{CC: "DE", Host: "evil.example.com", IP: "10.1.2.3"})
	if dialed.Load() != 0 || r.Verdict != Failed {
		t.Fatalf("dialed %d, verdict %s", dialed.Load(), r.Verdict)
	}
}

func TestFold(t *testing.T) {
	r := func(v Outcome) TargetResult { return TargetResult{Verdict: v, RTTms: 10} }
	cases := []struct {
		rs   []TargetResult
		want string
	}{
		{[]TargetResult{r(OK), r(OK)}, Reachable},
		{[]TargetResult{r(OK), r(Timeout)}, Partial},
		{[]TargetResult{r(Reset), r(Timeout)}, Interfered},
		{[]TargetResult{r(Tampered), r(Tampered)}, Interfered},
		{[]TargetResult{r(Timeout), r(NoRoute)}, Unreachable},
		{[]TargetResult{r(Failed), r(Timeout)}, Unknown},
		{nil, Unknown},
	}
	for _, c := range cases {
		if got := Fold("CN", c.rs).Verdict; got != c.want {
			t.Errorf("%v: got %s want %s", c.rs, got, c.want)
		}
	}
	if d := Fold("CN", []TargetResult{r(Reset), r(Reset), r(Timeout)}).Detail; d != "reset 2, timeout 1" {
		t.Errorf("detail %q", d)
	}
}

func TestOutboundControlsAndCountries(t *testing.T) {
	ts := []Target{
		{CC: "NL", Host: "nl-a.anchors.atlas.ripe.net", IP: "193.0.0.10", ASN: 1},
		{CC: "CN", Host: "cn-a.anchors.atlas.ripe.net", IP: "193.0.0.20", ASN: 2},
		{CC: "CN", Host: "cn-b.anchors.atlas.ripe.net", IP: "193.0.0.21", ASN: 3},
		{CC: "JP", Host: "jp-a.anchors.atlas.ripe.net", IP: "193.0.0.30", ASN: 4},
	}
	tlsOK := tlsServer(t)
	answers := map[string]string{}
	for _, x := range ts {
		answers[x.IP] = listen(t, httpAnswer(`{"anchor":"`+x.Host+`"}`, 200))
	}
	var blocked atomic.Bool
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(addr)
		if strings.HasPrefix(host, "193.0.0.2") && blocked.Load() {
			return nil, syscall.ECONNRESET
		}
		if strings.HasPrefix(host, "193.0.0.1") && blocked.Load() && port == "" {
			return nil, nil
		}
		var d net.Dialer
		if port == "443" {
			return d.DialContext(ctx, "tcp", tlsOK)
		}
		return d.DialContext(ctx, "tcp", answers[host])
	}
	blocked.Store(true)
	res, err := Outbound(context.Background(), Options{Targets: ts, Prober: Prober{Dial: dial, Timeout: 2 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range res.Countries {
		got[c.CC] = c.Verdict
	}
	if got["CN"] != Interfered || got["JP"] != Reachable || got["NL"] != Reachable {
		t.Fatalf("verdicts %v", got)
	}
	// controls silent: no verdict at all
	dead := func(context.Context, string, string) (net.Conn, error) { return nil, context.DeadlineExceeded }
	if _, err := Outbound(context.Background(), Options{Targets: ts, Prober: Prober{Dial: dead}}); !errors.Is(err, ErrNoConnectivity) {
		t.Fatalf("want ErrNoConnectivity, got %v", err)
	}
}

// ---------- Globalping ----------

func TestInboundRequest(t *testing.T) {
	self := netip.MustParseAddr("193.0.0.5")
	b, err := InboundRequest(self, []string{"cn", "DE", "DE", "bad"}, 443)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := json.Marshal(b)
	want := `{"inProgressUpdates":false,"locations":[{"country":"CN","limit":1},{"country":"DE","limit":1}],"measurementOptions":{"packets":3,"port":443,"protocol":"TCP"},"target":"193.0.0.5","type":"ping"}`
	if string(j) != want {
		t.Fatalf("got %s", j)
	}
	if _, err := InboundRequest(netip.MustParseAddr("10.0.0.1"), []string{"DE"}, 0); err == nil {
		t.Fatal("a private self must be refused")
	}
	many := make([]string, 0, 80)
	for a := 'A'; a <= 'Z'; a++ {
		for _, b := range "ABC" {
			many = append(many, string(a)+string(b))
		}
	}
	b, _ = InboundRequest(self, many, 0)
	if n := len(b["locations"].([]map[string]any)); n != MaxAnonProbes {
		t.Fatalf("%d locations, want the anonymous cap %d", n, MaxAnonProbes)
	}
}

func TestGlobalpingMeasure(t *testing.T) {
	var polls atomic.Int32
	target := "193.0.0.5"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/measurements":
			if r.Header.Get("Authorization") != "Bearer tok" {
				t.Errorf("token not sent")
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["target"] != "193.0.0.5" {
				t.Errorf("target %v", body["target"])
			}
			w.WriteHeader(202)
			_, _ = io.WriteString(w, `{"id":"abcDEF123456","probesCount":3}`)
		case r.Method == http.MethodGet && r.URL.Path == "/measurements/abcDEF123456":
			status := "in-progress"
			if polls.Add(1) >= 2 {
				status = "finished"
			}
			fmt.Fprintf(w, `{"id":"abcDEF123456","type":"ping","status":%q,"target":%q,"results":[
{"probe":{"country":"CN","asn":4134},"result":{"status":"finished","stats":{"total":3,"rcv":0}}},
{"probe":{"country":"DE","asn":3320},"result":{"status":"finished","stats":{"total":3,"rcv":3}}},
{"probe":{"country":"US","asn":7922},"result":{"status":"failed","failureSource":"internal","stats":{"total":0,"rcv":0}}}]}`, status, target)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	g := Globalping{Base: srv.URL, Token: "tok", Sleep: func(context.Context, time.Duration) error { return nil }}
	m, err := g.Measure(context.Background(), netip.MustParseAddr(target), []string{"CN", "DE", "US"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "abcDEF123456" || polls.Load() != 2 {
		t.Fatalf("id %s polls %d", m.ID, polls.Load())
	}
	got := FoldInbound(m)
	if len(got) != 2 || got[0].CC != "CN" || got[0].Verdict != Unreachable || got[1].Verdict != Reachable {
		t.Fatalf("fold %+v", got)
	}
	// a measurement that comes back for another target is refused
	target = "193.0.0.6"
	polls.Store(5)
	if _, err := g.Measure(context.Background(), netip.MustParseAddr("193.0.0.5"), []string{"CN"}, 0); err == nil || !strings.Contains(err.Error(), "not this server") {
		t.Fatalf("want a target mismatch, got %v", err)
	}
}

func TestGlobalpingRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }))
	defer srv.Close()
	_, err := Globalping{Base: srv.URL}.Measure(context.Background(), netip.MustParseAddr("193.0.0.5"), []string{"DE"}, 0)
	if err == nil || !strings.Contains(err.Error(), "hourly limit") {
		t.Fatalf("got %v", err)
	}
}
