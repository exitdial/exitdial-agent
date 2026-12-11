package reach

// The agent's responder: the two things Globalping probes measure on an exit that the
// customer chose to measure. TCP serves a fixed answer over TLS with a self-signed certificate; UDP answers one kind
// of DNS query (a TXT for the nonce's name). Nothing else is served.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cutPath = "/.well-known/exitdial/cut"
	okPath  = "/.well-known/exitdial/ok"

	cutPadLen  = 12000 // x-exitdial-pad, bytes
	cutBodyLen = 10240 // body of the cut answer

	maxResponderConns = 8  // TCP connections at once
	httpPerMinute     = 30 // requests a minute per source address
	dnsPerSecond      = 10 // answers a second per source address
	dnsSlack          = 40 // an answer may be at most this many bytes longer than its query (no amplification)
	dnsMaxQuery       = 512
	responderTimeout  = 10 * time.Second
)

var nonceRe = regexp.MustCompile(`^[a-z0-9]{16,32}$`)

// Responder serves the cut and UDP checks on this exit. Its nonce comes from the service (SetNonce).
type Responder struct {
	Log *slog.Logger // optional; errors of the listeners go here

	mu    sync.Mutex
	nonce string
	cert  tls.Certificate
	now   func() time.Time

	httpLim *rateLimit
	dnsLim  *rateLimit
}

// NewResponder makes the responder with a fresh self-signed ECDSA certificate. It serves nothing until Start.
func NewResponder() (*Responder, error) {
	cert, err := newResponderCert(time.Now())
	if err != nil {
		return nil, err
	}
	return &Responder{
		cert:    cert,
		now:     time.Now,
		httpLim: newRateLimit(httpPerMinute, time.Minute),
		dnsLim:  newRateLimit(dnsPerSecond, time.Second),
	}, nil
}

// SetNonce sets the nonce the cut header and the DNS answer carry. Only [a-z0-9] of 16 to 32 characters is accepted.
func (r *Responder) SetNonce(n string) error {
	if !nonceRe.MatchString(n) {
		return errors.New("responder nonce must be 16 to 32 characters of a-z and 0-9")
	}
	r.mu.Lock()
	r.nonce = n
	r.mu.Unlock()
	return nil
}

func (r *Responder) getNonce() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nonce
}

// Start listens on the given ports (0 = that part is off) and serves until ctx ends. It returns once the ports are
// bound; a failure to bind is returned, and nothing is left running.
func (r *Responder) Start(ctx context.Context, tcpPort, udpPort int) error {
	if tcpPort < 0 || tcpPort > 65535 || udpPort < 0 || udpPort > 65535 {
		return errors.New("responder: ports must be 1 to 65535")
	}
	var tln net.Listener
	var upc net.PacketConn
	if tcpPort > 0 {
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(tcpPort))
		if err != nil {
			return fmt.Errorf("responder: tcp %d: %w", tcpPort, err)
		}
		tln = ln
	}
	if udpPort > 0 {
		pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(udpPort))
		if err != nil {
			if tln != nil {
				tln.Close()
			}
			return fmt.Errorf("responder: udp %d: %w", udpPort, err)
		}
		upc = pc
	}
	if tln != nil {
		go func() { r.logErr("tcp", r.serveTCP(ctx, tln)) }()
	}
	if upc != nil {
		go func() { r.logErr("udp", r.serveDNS(ctx, upc)) }()
	}
	return nil
}

func (r *Responder) logErr(what string, err error) {
	if err != nil && r.Log != nil {
		r.Log.Warn("responder stopped", "proto", what, "err", err.Error())
	}
}

// ---------- TCP ----------

// serveTCP serves HTTPS on ln until ctx ends. It is exported to tests through Start only; tests call it directly
// with a loopback listener.
func (r *Responder) serveTCP(ctx context.Context, raw net.Listener) error {
	lim := &limitListener{Listener: raw, sem: make(chan struct{}, maxResponderConns), done: make(chan struct{})}
	tln := tls.NewListener(lim, &tls.Config{Certificates: []tls.Certificate{r.cert}, MinVersion: tls.VersionTLS12})
	srv := &http.Server{
		Handler:           http.HandlerFunc(r.serveHTTP),
		ReadHeaderTimeout: responderTimeout,
		ReadTimeout:       responderTimeout,
		WriteTimeout:      responderTimeout,
		IdleTimeout:       responderTimeout,
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	err := srv.Serve(tln)
	if ctx.Err() != nil || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// serveHTTP answers the two paths. Every request counts against the source's limit; anything but a GET of one of
// the two paths is a 404.
func (r *Responder) serveHTTP(w http.ResponseWriter, req *http.Request) {
	if !r.httpLim.allow(sourceKey(req.RemoteAddr), r.now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if req.Method != http.MethodGet || (req.URL.Path != cutPath && req.URL.Path != okPath) {
		http.NotFound(w, req)
		return
	}
	if req.URL.Path == okPath {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", "2")
		w.Write([]byte("ok"))
		return
	}
	nonce := r.getNonce()
	if nonce == "" {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("x-exitdial-cut", nonce)
	w.Header().Set("x-exitdial-pad", strings.Repeat("a", cutPadLen))
	w.Header().Set("Content-Length", strconv.Itoa(cutBodyLen))
	w.WriteHeader(http.StatusOK)
	w.Write(bytes.Repeat([]byte("a"), cutBodyLen))
}

// limitListener allows at most cap(sem) connections at once: Accept waits for a free slot. Closing the listener (or
// ctx ending) wakes a waiting Accept.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &slotConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type slotConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// ---------- UDP (DNS) ----------

// serveDNS answers DNS queries on pc until ctx ends. Only the answers that pass answerDNS are sent.
func (r *Responder) serveDNS(ctx context.Context, pc net.PacketConn) error {
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	buf := make([]byte, dnsMaxQuery+1)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue // e.g. an ICMP error reported on Windows: keep serving
		}
		if n > dnsMaxQuery {
			continue
		}
		nonce := r.getNonce()
		resp, ok := answerDNS(buf[:n], nonce)
		if !ok || !r.dnsLim.allow(sourceKey(addr.String()), r.now()) {
			continue
		}
		pc.WriteTo(resp, addr)
	}
}

// answerDNS returns the answer to one query, or false when the query gets no answer (drop it silently). It answers
// only a standard query with one question: class IN, type TXT, name <nonce>.probe.exitdial.com (any case, the trailing
// dot optional). The answer is the question echoed back plus one TXT record exitdial=<nonce>, TTL 0, with the query's
// id. The answer must not be more than dnsSlack bytes longer than the query.
func answerDNS(q []byte, nonce string) ([]byte, bool) {
	if nonce == "" || len(q) < 12 {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(q[2:4])
	if flags&0x8000 != 0 || (flags>>11)&0xF != 0 { // a response, or not a QUERY
		return nil, false
	}
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil, false
	}
	off := 12
	var labels []string
	total := 0
	for {
		if off >= len(q) {
			return nil, false
		}
		l := int(q[off])
		if l == 0 {
			off++
			break
		}
		if l > 63 { // includes compression pointers, which a query does not need
			return nil, false
		}
		if off+1+l > len(q) {
			return nil, false
		}
		total += l + 1
		if total > 255 {
			return nil, false
		}
		labels = append(labels, string(q[off+1:off+1+l]))
		off += 1 + l
	}
	if off+4 > len(q) {
		return nil, false
	}
	qtype := binary.BigEndian.Uint16(q[off : off+2])
	qclass := binary.BigEndian.Uint16(q[off+2 : off+4])
	if qtype != 16 || qclass != 1 {
		return nil, false
	}
	if strings.ToLower(strings.Join(labels, ".")) != strings.ToLower(nonce+"."+ProbeZone) {
		return nil, false
	}
	question := q[12 : off+4]
	txt := "exitdial=" + nonce
	resp := make([]byte, 0, 12+len(question)+12+1+len(txt))
	var hdr [12]byte
	copy(hdr[0:2], q[0:2])
	binary.BigEndian.PutUint16(hdr[2:4], 0x8000|0x0400|(flags&0x0100)) // response, authoritative, RD copied
	binary.BigEndian.PutUint16(hdr[4:6], 1)                            // QDCOUNT
	binary.BigEndian.PutUint16(hdr[6:8], 1)                            // ANCOUNT
	resp = append(resp, hdr[:]...)
	resp = append(resp, question...)
	resp = append(resp, 0xC0, 0x0C) // name: pointer to the question name
	resp = binary.BigEndian.AppendUint16(resp, 16)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, 0) // TTL 0
	resp = binary.BigEndian.AppendUint16(resp, uint16(1+len(txt)))
	resp = append(resp, byte(len(txt)))
	resp = append(resp, txt...)
	if len(resp) > len(q)+dnsSlack {
		return nil, false
	}
	return resp, true
}

// ---------- rate limits ----------

// rateLimit allows max events per window for each key.
type rateLimit struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

func newRateLimit(max int, window time.Duration) *rateLimit {
	return &rateLimit{max: max, window: window, hits: map[string][]time.Time{}}
}

func (l *rateLimit) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 4096 { // forget sources that are quiet now
		for k, ts := range l.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > l.window {
				delete(l.hits, k)
			}
		}
	}
	cut := now.Add(-l.window)
	var kept []time.Time
	for _, t := range l.hits[key] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.max {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	return true
}

// sourceKey is the address part of "host:port" (or of the address itself).
func sourceKey(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// ---------- certificate ----------

// newResponderCert makes a self-signed ECDSA P-256 certificate, valid for a year. The probes do not verify it: its
// fingerprint is compared with the controls'.
func newResponderCert(now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "exitdial responder"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
