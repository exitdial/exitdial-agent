package check

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Family forces the IP version used for every connection.
type Family int

const (
	Auto Family = iota
	IPv4
	IPv6
)

// BrowserUA is the User-Agent sent unless a request overrides it: the current stable Chrome on Windows, in the
// reduced form Chrome itself sends. Keep it current (TestBrowserUAIsRecent says when): sites refuse old browsers.
const BrowserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"

// DefaultMaxBody caps how much of a response body is read.
const DefaultMaxBody = 1 << 20

// Client wraps http.Client with a private cookie jar, browser-like headers,
// IP family forcing, redirect recording and body caps. Create one per check.
type Client struct {
	// IPCountry is the ISO country of the egress IP according to whoami
	// (empty if unknown). Checks use it to tell "region" from "flagged".
	IPCountry string
	Family    Family

	jar       *cookiejar.Jar
	transport http.RoundTripper
}

// ClientOptions configures NewClient.
type ClientOptions struct {
	Family    Family
	IPCountry string
	// Transport replaces the network transport (tests).
	Transport http.RoundTripper
}

// NewClient returns a client with a fresh cookie jar.
func NewClient(o ClientOptions) *Client {
	jar, _ := cookiejar.New(nil)
	c := &Client{IPCountry: o.IPCountry, Family: o.Family, jar: jar, transport: o.Transport}
	if c.transport == nil {
		c.transport = newTransport(o.Family)
	}
	return c
}

func newTransport(f Family) *http.Transport { return NewTransport(f, nil) }

// NewTransport is the network transport of every check. control, when set, runs before each connection with
// the address actually dialled ("ip:port"), so it sees the resolved address (custom checks refuse private ones).
func NewTransport(f Family, control func(network, address string, c syscall.RawConn) error) *http.Transport {
	network := map[Family]string{Auto: "tcp", IPv4: "tcp4", IPv6: "tcp6"}[f]
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second, Control: control}
	return &http.Transport{
		Proxy: ProxyFunc,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       5 * time.Second,
		DisableCompression:    false,
	}
}

// Req describes one request.
type Req struct {
	Method string // default GET
	URL    string
	Header http.Header // overrides defaults when set
	Body   []byte
	// NoRedirect returns the first 3xx response instead of following it.
	NoRedirect bool
	// MaxRedirects caps followed redirects (0 = the default limit of 9).
	MaxRedirects int
	// OnRedirect may refuse a redirect or change the next request's headers (custom checks: https only, public
	// hosts, user headers only on the first origin). via holds the requests made so far, the first one first.
	OnRedirect func(next *http.Request, via []*http.Request) error
	// NoBrowserHeaders starts from no default headers except a User-Agent.
	NoBrowserHeaders bool
	// MaxBody overrides DefaultMaxBody.
	MaxBody int64
	// StopAfter ends the body read as soon as this marker has been seen,
	// so large pages are not downloaded completely.
	StopAfter string
	// StopPad is how many bytes after StopAfter are still read (default 64).
	StopPad int
}

// Response is a fully read (and possibly truncated) HTTP response.
type Response struct {
	Status    int
	Header    http.Header
	Body      []byte
	URL       *url.URL // final URL
	Hops      []string // URLs visited before the final one
	Truncated bool
}

// Text returns the body as a string.
func (r *Response) Text() string { return string(r.Body) }

// Contains reports whether the body contains s.
func (r *Response) Contains(s string) bool { return bytes.Contains(r.Body, []byte(s)) }

// Get is a plain GET following redirects.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	return c.Do(ctx, Req{URL: rawURL})
}

// Cookie returns the value of a cookie the jar holds for rawURL.
func (c *Client) Cookie(rawURL, name string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	for _, ck := range c.jar.Cookies(u) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

// SetCookie stores a cookie for rawURL's host (and its subdomains) in the
// jar, as a browser would hold one from an earlier visit.
func (c *Client) SetCookie(rawURL, name, value string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	host := u.Hostname()
	if i := strings.Index(host, "."); i >= 0 && strings.Count(host, ".") >= 2 {
		host = host[i:] // www.youtube.com -> .youtube.com
	}
	c.jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/", Domain: host, Secure: u.Scheme == "https"}})
}

// BrowserHeaders returns the default browser-like request headers.
func BrowserHeaders() http.Header {
	h := http.Header{}
	h.Set("User-Agent", BrowserUA)
	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Upgrade-Insecure-Requests", "1")
	h.Set("Sec-Fetch-Dest", "document")
	h.Set("Sec-Fetch-Mode", "navigate")
	h.Set("Sec-Fetch-Site", "none")
	h.Set("Sec-Fetch-User", "?1")
	// Chrome sends these client hints with every request; a Chrome User-Agent without them looks like a script.
	h.Set("Sec-Ch-Ua", secChUa)
	h.Set("Sec-Ch-Ua-Mobile", "?0")
	h.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	return h
}

// secChUa is the Sec-Ch-Ua brand list that goes with BrowserUA.
var secChUa = func() string {
	v := strings.TrimSuffix(strings.SplitN(strings.SplitN(BrowserUA, "Chrome/", 2)[1], ".", 2)[0], " ")
	return `"Google Chrome";v="` + v + `", "Chromium";v="` + v + `", "Not_A Brand";v="99"`
}()

// Do performs the request.
func (c *Client) Do(ctx context.Context, r Req) (*Response, error) {
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, body)
	if err != nil {
		return nil, err
	}
	req.Header = BrowserHeaders()
	if r.NoBrowserHeaders {
		req.Header = http.Header{"User-Agent": {BrowserUA}}
	}
	for k, v := range r.Header {
		if len(v) == 0 {
			req.Header.Del(k)
			continue
		}
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	if req.Header.Get("User-Agent") != BrowserUA {
		// the step speaks as another client: Chrome's client hints would contradict it
		for _, k := range []string{"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform"} {
			req.Header.Del(k)
		}
	}
	var hops []string
	hc := &http.Client{
		Transport: c.transport,
		Jar:       c.jar,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if r.NoRedirect {
				return http.ErrUseLastResponse
			}
			// via holds the requests made so far: following this redirect is number len(via)
			if r.MaxRedirects > 0 && len(via) > r.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", r.MaxRedirects)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if r.OnRedirect != nil {
				if err := r.OnRedirect(next, via); err != nil {
					return err
				}
			}
			hops = append(hops, via[len(via)-1].URL.String())
			return nil
		},
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	max := r.MaxBody
	if max <= 0 {
		max = DefaultMaxBody
	}
	buf, trunc, err := readCapped(resp.Body, max, r.StopAfter, r.StopPad)
	out := &Response{Status: resp.StatusCode, Header: resp.Header, Body: buf, URL: resp.Request.URL, Hops: hops, Truncated: trunc}
	// A 2xx body cut off by a read error must not be judged: a missing marker would read as "not blocked".
	// (Non-2xx answers keep what arrived; their status code is the signal.)
	if err != nil && resp.StatusCode < 300 {
		return nil, fmt.Errorf("reading the answer failed after %d bytes: %w", len(buf), err)
	}
	return out, nil
}

func readCapped(r io.Reader, max int64, stop string, pad int) ([]byte, bool, error) {
	if pad <= 0 {
		pad = 64
	}
	var buf bytes.Buffer
	chunk := make([]byte, 32<<10)
	marker := []byte(stop)
	for {
		// never read past max: the last read asks only for what is left
		want := int64(len(chunk))
		if left := max - int64(buf.Len()); left < want {
			want = left
		}
		if want <= 0 {
			return buf.Bytes(), true, nil
		}
		n, err := r.Read(chunk[:want])
		if n > 0 {
			buf.Write(chunk[:n])
			if len(marker) > 0 {
				if i := bytes.Index(buf.Bytes(), marker); i >= 0 && buf.Len() >= i+len(marker)+pad {
					return buf.Bytes(), true, nil
				}
			}
			if int64(buf.Len()) >= max {
				return buf.Bytes(), true, nil
			}
		}
		if err == io.EOF {
			return buf.Bytes(), false, nil
		}
		if err != nil {
			return buf.Bytes(), false, err
		}
	}
}

// NetErr turns a transport error into a failed (or unknown) Result.
func NetErr(err error) Result {
	if err == nil {
		return FailedRes("Unexpected answer")
	}
	msg := err.Error()
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return FailedRes("Timed out")
	case errors.Is(err, context.Canceled):
		return FailedRes("Cancelled")
	case strings.Contains(msg, "no suitable address"):
		return UnknownRes("Host has no address of the requested IP version")
	case strings.Contains(msg, "no such host"):
		return FailedRes("DNS lookup failed")
	case strings.Contains(msg, "connection refused"):
		return FailedRes("Connection refused")
	case strings.Contains(msg, "reset by peer") || strings.Contains(msg, "EOF"):
		return FailedRes("Connection reset")
	case strings.Contains(msg, "tls:") || strings.Contains(msg, "certificate"):
		return FailedRes("TLS error")
	}
	return FailedRes(fmt.Sprintf("Network error: %s", clip(shorten(msg), 55)))
}

func shorten(s string) string {
	if i := strings.LastIndex(s, ": "); i >= 0 && i+2 < len(s) {
		return s[i+2:]
	}
	return s
}

// Clip shortens s to n runes, ending in "…" when cut.
func Clip(s string, n int) string { return clip(s, n) }

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
