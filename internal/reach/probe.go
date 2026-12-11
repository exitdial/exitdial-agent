package reach

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

// Outcome of one step against one target.
type Outcome string

const (
	OK       Outcome = "ok"
	Skipped  Outcome = "skipped"  // not run because an earlier step failed
	Refused  Outcome = "refused"  // TCP reset in answer to the connection request
	Reset    Outcome = "reset"    // connected, then cut (reset or closed) before the answer
	Timeout  Outcome = "timeout"  // no answer in time
	NoRoute  Outcome = "noroute"  // the network said there is no route (ICMP unreachable)
	Tampered Outcome = "tampered" // an answer came, but not the target's (another page, another certificate shape)
	Failed   Outcome = "error"    // anything else
)

// TargetResult is what one target answered.
type TargetResult struct {
	CC    string  `json:"cc"`
	Host  string  `json:"host"`
	ASN   int     `json:"asn"`
	TCP   Outcome `json:"tcp"`   // TCP connect to 443
	TLS   Outcome `json:"tls"`   // TLS handshake on 443 with the anchor's name
	HTTP  Outcome `json:"http"`  // GET / on 80; the answer must name the anchor
	RTTms int     `json:"rttMs"` // TCP connect time on 443, 0 if it failed
	// Verdict is the target's overall outcome (verdict()).
	Verdict Outcome `json:"verdict"`
}

// Dialer opens TCP connections; tests replace it.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Prober runs the steps. The zero value is usable.
type Prober struct {
	Dial      Dialer
	Timeout   time.Duration // per step, default 6 s
	UserAgent string        // sent with the HTTP step
	Network   string        // "tcp4" by default; "tcp6" probes the targets' IPv6 addresses (Target.IP6)
}

func (p Prober) defaults() Prober {
	if p.Timeout <= 0 {
		p.Timeout = 6 * time.Second
	}
	if p.Network == "" {
		p.Network = "tcp4"
	}
	if p.Dial == nil {
		d := &net.Dialer{}
		p.Dial = d.DialContext
	}
	if p.UserAgent == "" {
		p.UserAgent = "exitdial-reach (+https://exitdial.com/docs/reachability)"
	}
	return p
}

// Probe runs the TCP, TLS and HTTP steps against t. It never probes an invalid target.
func (p Prober) Probe(ctx context.Context, t Target) TargetResult {
	p = p.defaults()
	r := TargetResult{CC: t.CC, Host: t.Host, ASN: t.asn(p.Network), TCP: Skipped, TLS: Skipped, HTTP: Skipped}
	ip := t.addr(p.Network)
	if t.Valid() != "" || ip == "" {
		r.TCP, r.Verdict = Failed, Failed
		return r
	}
	// 443: connect, then a TLS handshake with the anchor's name. Anchors do not use a public CA, so the chain is
	// not verified; a handshake that completes with any certificate counts as an answer from the target.
	start := time.Now()
	c, err := p.dial(ctx, net.JoinHostPort(ip, "443"))
	r.TCP = classify(err)
	if err == nil {
		r.RTTms = max(1, int(time.Since(start).Milliseconds()))
		r.TLS = p.handshake(ctx, c, t.Host)
	}
	// 80: a small GET; the anchor answers {"anchor": "<its name>", ...}
	r.HTTP = p.get(ctx, t, ip)
	r.Verdict = verdict(r)
	return r
}

func (p Prober) dial(ctx context.Context, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	return p.Dial(ctx, p.Network, addr)
}

func (p Prober) handshake(ctx context.Context, c net.Conn, host string) Outcome {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(p.Timeout))
	tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // reachability only; no data is sent
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	err := tc.HandshakeContext(ctx)
	if err == nil {
		if len(tc.ConnectionState().PeerCertificates) == 0 {
			return Tampered
		}
		return OK
	}
	var alert tls.AlertError
	var rec tls.RecordHeaderError
	if errors.As(err, &rec) {
		return Tampered // something that is not TLS answered on 443
	}
	if errors.As(err, &alert) {
		return Failed // a TLS answer refusing us: the target spoke, but not as expected
	}
	return classify(err)
}

// MaxAnswer caps what is read from the HTTP step.
const MaxAnswer = 8 << 10

func (p Prober) get(ctx context.Context, t Target, ip string) Outcome {
	c, err := p.dial(ctx, net.JoinHostPort(ip, "80"))
	if err != nil {
		return classify(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(p.Timeout))
	req := "GET / HTTP/1.1\r\nHost: " + t.Host + "\r\nUser-Agent: " + p.UserAgent + "\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		return classify(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, MaxAnswer)), nil)
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return Reset
		}
		if o := classify(err); o != Failed {
			return o
		}
		return Tampered // bytes came back, but not HTTP
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer))
	if err != nil && len(body) == 0 {
		return classify(err)
	}
	if resp.StatusCode != http.StatusOK || !NamesAnchor(body, t.Host) {
		return Tampered
	}
	return OK
}

// NamesAnchor reports whether an anchor's answer names host: {"anchor":"<host>",...}.
func NamesAnchor(body []byte, host string) bool {
	var a struct {
		Anchor string `json:"anchor"`
	}
	return json.Unmarshal(body, &a) == nil && strings.EqualFold(a.Anchor, host)
}

// Windows socket errors, which syscall's ECONN* constants do not match there (WSAECONNRESET and so on).
var wsaOutcome = map[syscall.Errno]Outcome{10054: Reset, 10053: Reset, 10061: Refused, 10060: Timeout, 10065: NoRoute, 10051: NoRoute}

// classify maps a network error to an outcome.
func classify(err error) Outcome {
	if err == nil {
		return OK
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if o, ok := wsaOutcome[errno]; ok {
			return o
		}
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return Refused
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return Reset
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return NoRoute
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return Timeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return Timeout
	}
	return Failed
}

// verdict folds the steps: the target answered as itself on both ports = OK. Otherwise the strongest sign wins:
// a foreign answer (Tampered), then a cut (Refused, Reset), then silence (Timeout, NoRoute).
func verdict(r TargetResult) Outcome {
	if r.HTTP == OK && (r.TLS == OK || r.TLS == Failed) {
		return OK
	}
	steps := []Outcome{r.TCP, r.TLS, r.HTTP}
	for _, want := range []Outcome{Tampered, Reset, Refused, Timeout, NoRoute} {
		for _, s := range steps {
			if s == want {
				return want
			}
		}
	}
	if r.HTTP == OK || r.TLS == OK {
		return OK
	}
	return Failed
}
