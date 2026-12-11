package reach

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testNonce = "k3v9q2wz7mxb5ntc" // 16 characters

// dnsQuery builds a standard query with one question (name in dotted form, optional trailing dot).
func dnsQuery(id uint16, name string, qtype, qclass uint16, flags uint16) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], id)
	binary.BigEndian.PutUint16(q[2:4], flags)
	binary.BigEndian.PutUint16(q[4:6], 1)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, qtype)
	q = binary.BigEndian.AppendUint16(q, qclass)
	return q
}

func txtQuery(name string) []byte { return dnsQuery(0xbeef, name, 16, 1, 0x0100) }

func TestSetNonce(t *testing.T) {
	r, err := NewResponder()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"", "short", "UPPERCASE1234567", "has-dash-12345678", strings.Repeat("a", 33), "k3v9q2 wz7mxb5ntc"} {
		if r.SetNonce(n) == nil {
			t.Errorf("nonce %q accepted", n)
		}
	}
	for _, n := range []string{testNonce, strings.Repeat("a", 32)} {
		if err := r.SetNonce(n); err != nil {
			t.Errorf("nonce %q: %v", n, err)
		}
	}
}

func TestAnswerDNS(t *testing.T) {
	name := testNonce + ".probe.exitdial.com"
	cases := []struct {
		name  string
		query []byte
		nonce string
		ok    bool
	}{
		{"the nonce's TXT name", txtQuery(name), testNonce, true},
		{"upper case name", txtQuery(strings.ToUpper(name)), testNonce, true},
		{"trailing dot", txtQuery(name + "."), testNonce, true},
		{"another nonce", txtQuery(name), "zzzzzzzzzzzzzzzz", false},
		{"not the zone", txtQuery(testNonce + ".example.com"), testNonce, false},
		{"A query for the name", dnsQuery(1, name, 1, 1, 0x0100), testNonce, false},
		{"class CH", dnsQuery(1, name, 16, 3, 0x0100), testNonce, false},
		{"a response, not a query", dnsQuery(1, name, 16, 1, 0x8100), testNonce, false},
		{"opcode STATUS", dnsQuery(1, name, 16, 1, 0x1000), testNonce, false},
		{"no nonce set yet", txtQuery(name), "", false},
		{"truncated header", txtQuery(name)[:9], testNonce, false},
		{"truncated question", txtQuery(name)[:20], testNonce, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, ok := answerDNS(c.query, c.nonce)
			if ok != c.ok {
				t.Fatalf("answered %v, want %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if binary.BigEndian.Uint16(resp[0:2]) != 0xbeef {
				t.Errorf("id not echoed")
			}
			flags := binary.BigEndian.Uint16(resp[2:4])
			if flags&0x8000 == 0 || flags&0x000F != 0 || flags&0x0100 == 0 {
				t.Errorf("flags %#x: want QR, RCODE 0, RD copied", flags)
			}
			if binary.BigEndian.Uint16(resp[6:8]) != 1 {
				t.Errorf("ANCOUNT %d", binary.BigEndian.Uint16(resp[6:8]))
			}
			if !bytes.Contains(resp, []byte("exitdial="+c.nonce)) {
				t.Errorf("TXT exitdial=%s missing", c.nonce)
			}
			// the answer record: pointer, TXT, IN, TTL 0
			ans := resp[len(c.query):]
			if !bytes.HasPrefix(ans, []byte{0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 0}) {
				t.Errorf("answer header % x", ans[:10])
			}
			if len(resp) > len(c.query)+dnsSlack {
				t.Errorf("answer %d bytes for a %d byte query", len(resp), len(c.query))
			}
		})
	}
}

// The answer may be at most 40 bytes longer than the query. The TXT record carries the nonce, so with the nonces the
// service uses (16 to 32 characters) only the shorter ones fit; longer ones are dropped, never sent larger.
func TestAnswerDNSSizeBound(t *testing.T) {
	short := "abcdefghijklmnop" // 16
	long := strings.Repeat("q", 32)
	if _, ok := answerDNS(txtQuery(short+".probe.exitdial.com"), short); !ok {
		t.Error("a 16-character nonce is dropped")
	}
	if _, ok := answerDNS(txtQuery(long+".probe.exitdial.com"), long); ok {
		t.Error("a 32-character nonce answer is larger than the query plus 40 bytes")
	}
}

func TestAnswerDNSRejectsCompression(t *testing.T) {
	q := txtQuery(testNonce + ".probe.exitdial.com")
	q[12] = 0xC0 // a pointer where the first label is
	if _, ok := answerDNS(q, testNonce); ok {
		t.Error("a compressed name was answered")
	}
}

// responderHTTPTest makes a responder with its HTTP handler and the given nonce ("" = none).
func responderHTTPTest(t *testing.T, nonce string) *Responder {
	t.Helper()
	r, err := NewResponder()
	if err != nil {
		t.Fatal(err)
	}
	if nonce != "" {
		if err := r.SetNonce(nonce); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func TestResponderHTTPPaths(t *testing.T) {
	r := responderHTTPTest(t, "")
	get := func(path, method, addr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = addr
		w := httptest.NewRecorder()
		r.serveHTTP(w, req)
		return w
	}
	if w := get(cutPath, http.MethodGet, "192.0.2.1:1"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("cut before a nonce: %d", w.Code)
	}
	if w := get(okPath, http.MethodGet, "192.0.2.2:1"); w.Code != http.StatusOK || w.Body.String() != "ok" {
		t.Fatalf("ok: %d %q", w.Code, w.Body.String())
	}
	for _, c := range []struct{ path, method string }{
		{"/", http.MethodGet}, {"/index.html", http.MethodGet}, {cutPath + "/x", http.MethodGet},
		{cutPath, http.MethodPost}, {okPath, http.MethodPut}, {"/.well-known/exitdial/cut.txt", http.MethodGet},
	} {
		if w := get(c.path, c.method, "192.0.2.3:1"); w.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d, want 404", c.method, c.path, w.Code)
		}
	}
	if err := r.SetNonce(testNonce); err != nil {
		t.Fatal(err)
	}
	w := get(cutPath+"?x=1", http.MethodGet, "192.0.2.4:1")
	if w.Code != http.StatusOK {
		t.Fatalf("cut: %d", w.Code)
	}
	if got := w.Header().Get("x-exitdial-cut"); got != testNonce {
		t.Errorf("x-exitdial-cut %q", got)
	}
	if got := len(w.Header().Get("x-exitdial-pad")); got != 12000 {
		t.Errorf("x-exitdial-pad %d bytes, want 12000", got)
	}
	if got := w.Body.Len(); got != 10240 {
		t.Errorf("cut body %d bytes, want 10240", got)
	}
}

func TestResponderHTTPRateLimit(t *testing.T) {
	r := responderHTTPTest(t, testNonce)
	now := time.Unix(1_000_000, 0)
	r.now = func() time.Time { return now }
	codes := map[int]int{}
	for i := 0; i < 31; i++ {
		req := httptest.NewRequest(http.MethodGet, okPath, nil)
		req.RemoteAddr = "192.0.2.10:4000"
		w := httptest.NewRecorder()
		r.serveHTTP(w, req)
		codes[w.Code]++
	}
	if codes[http.StatusOK] != 30 || codes[http.StatusTooManyRequests] != 1 {
		t.Fatalf("codes %v, want 30 OK and 1 429", codes)
	}
	// another source is not affected
	req := httptest.NewRequest(http.MethodGet, okPath, nil)
	req.RemoteAddr = "192.0.2.11:4000"
	w := httptest.NewRecorder()
	r.serveHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("other source: %d", w.Code)
	}
	// a minute later the first source may ask again
	now = now.Add(61 * time.Second)
	req = httptest.NewRequest(http.MethodGet, okPath, nil)
	req.RemoteAddr = "192.0.2.10:4000"
	w = httptest.NewRecorder()
	r.serveHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("after a minute: %d", w.Code)
	}
}

func TestRateLimitWindow(t *testing.T) {
	l := newRateLimit(2, time.Second)
	t0 := time.Unix(100, 0)
	if !l.allow("a", t0) || !l.allow("a", t0) || l.allow("a", t0) {
		t.Fatal("two in a second, then no")
	}
	if !l.allow("b", t0) {
		t.Fatal("keys share a limit")
	}
	if !l.allow("a", t0.Add(time.Second+time.Millisecond)) {
		t.Fatal("window did not slide")
	}
}

// TestResponderTCPLoopback serves the TLS listener on loopback and fetches the cut and ok paths over HTTPS.
func TestResponderTCPLoopback(t *testing.T) {
	r := responderHTTPTest(t, testNonce)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.serveTCP(ctx, ln) }()
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	base := "https://" + ln.Addr().String()
	resp, err := client.Get(base + cutPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("x-exitdial-cut") != testNonce || len(body) != 10240 || len(resp.Header.Get("x-exitdial-pad")) != 12000 {
		t.Fatalf("cut: %d nonce %q body %d", resp.StatusCode, resp.Header.Get("x-exitdial-cut"), len(body))
	}
	resp, err = client.Get(base + "/anything")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("other path: %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveTCP did not stop when ctx ended")
	}
}

// TestLimitListener: a ninth connection waits until a slot is free.
func TestLimitListener(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lim := &limitListener{Listener: raw, sem: make(chan struct{}, 2), done: make(chan struct{})}
	defer lim.Close()
	var dialed []net.Conn
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		dialed = append(dialed, c)
	}
	defer func() {
		for _, c := range dialed {
			c.Close()
		}
	}()
	a1, err := lim.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lim.Accept(); err != nil {
		t.Fatal(err)
	}
	third := make(chan net.Conn, 1)
	go func() {
		c, _ := lim.Accept()
		third <- c
	}()
	select {
	case <-third:
		t.Fatal("a third connection was accepted while two are open")
	case <-time.After(100 * time.Millisecond):
	}
	a1.Close() // frees a slot
	select {
	case c := <-third:
		if c == nil {
			t.Fatal("accept failed")
		}
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("third connection not accepted after a slot was freed")
	}
}

// TestResponderDNSLoopback sends queries to a UDP socket on loopback: only the nonce's TXT name is answered.
func TestResponderDNSLoopback(t *testing.T) {
	r := responderHTTPTest(t, testNonce)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.serveDNS(ctx, pc)
	cli, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ask := func(q []byte) []byte {
		cli.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if _, err := cli.Write(q); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		n, err := cli.Read(buf)
		if err != nil {
			return nil
		}
		return buf[:n]
	}
	if resp := ask(txtQuery(testNonce + ".probe.exitdial.com")); resp == nil || !bytes.Contains(resp, []byte("exitdial="+testNonce)) {
		t.Fatalf("no answer for the nonce name: % x", resp)
	}
	if resp := ask(txtQuery("other.probe.exitdial.com")); resp != nil {
		t.Fatalf("answered another name: % x", resp)
	}
	if resp := ask(dnsQuery(2, testNonce+".probe.exitdial.com", 1, 1, 0x0100)); resp != nil {
		t.Fatalf("answered an A query")
	}
}

// TestResponderStart drives Start itself: a taken port fails and nothing is left running; a free port serves on
// loopback until the context ends.
func TestResponderStart(t *testing.T) {
	r := responderHTTPTest(t, testNonce)
	hold, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := hold.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Start(ctx, port, 0); err == nil {
		t.Fatal("a port in use was bound")
	}
	if err := r.Start(ctx, 0, 0); err != nil {
		t.Fatalf("both off: %v", err)
	}
	if err := r.Start(ctx, 70000, 0); err == nil {
		t.Fatal("port 70000 accepted")
	}
	hold.Close()
	started := make(chan error, 1)
	go func() { started <- r.Start(ctx, port, 0) }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatalf("Start on a free port: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start blocked instead of returning")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	var resp *http.Response
	for i := 0; i < 50; i++ { // the listener may take a moment to be ready
		resp, err = client.Get("https://127.0.0.1:" + strconv.Itoa(port) + okPath)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Fatalf("ok path: %d %q", resp.StatusCode, body)
	}
}
