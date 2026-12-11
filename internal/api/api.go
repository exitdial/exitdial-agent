// Package api talks to the Exitdial cloud API (whoami, share).
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/remote"
	"exitdial.com/checker/internal/report"
)

// Client is a minimal API client.
type Client struct {
	Base    string
	Version string
	// Mode is "" for one-off checks, ModeAgent for the monitor agent, ModeLab for
	// our own lab vantages. It is added to the User-Agent, so the cloud's daily
	// run counters can tell them apart (it identifies the kind of run, not a user).
	Mode string
	HTTP *http.Client
	// InstallKey is the anonymous key sent to plan and classify (X-Install-Key); whoami fills it in when empty.
	InstallKey string
	// Token is the agent token; when set, plan and classify send it instead of the install key.
	Token string
}

// Modes for Client.Mode.
const (
	ModeAgent = "agent"
	ModeLab   = "lab"
	// ModeExporter is `exporter` (the local Prometheus endpoint).
	ModeExporter = "exporter"
)

// StatsOff reports whether runs should be left out of the service's daily statistics: EXITDIAL_NO_STATS=1
// (which --no-stats sets) or the DO_NOT_TRACK=1 convention.
func StatsOff() bool {
	return os.Getenv(brand.NoStatsEnv) == "1" || os.Getenv("DO_NOT_TRACK") == "1"
}

// UserAgent is "<name>/<version>[ <mode>] (+<homepage>)". With EXITDIAL_LAB=1 the mode is always "lab".
func (c *Client) UserAgent() string {
	mode := ""
	if c.Mode != "" {
		mode = " " + c.Mode
	}
	if os.Getenv(brand.LabEnv) == "1" {
		mode = " " + ModeLab
	}
	return fmt.Sprintf("%s/%s%s (+%s)", brand.Name, c.Version, mode, brand.Homepage)
}

// New returns a client for base (trailing slash trimmed). Family forces IPv4/IPv6
// so whoami reports the address family that is being checked. Callers check base with CheckBase first.
func New(base, version string, fam check.Family) *Client {
	return &Client{
		Base: strings.TrimRight(base, "/"), Version: version,
		HTTP: &http.Client{Timeout: 10 * time.Second, Transport: transport(fam), CheckRedirect: noRedirects},
	}
}

// CheckBase accepts an API base URL only over https, or plain http to a loopback host (local development),
// so the agent token is never sent in clear text.
func CheckBase(base string) error {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s=%q is not a URL", brand.APIEnv, base)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain credentials", brand.APIEnv)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("%s must be an https:// URL (plain http only for localhost), got %q", brand.APIEnv, u.Scheme+"://"+u.Host)
}

// IsLoopbackBase reports an API base on this machine (local development).
func IsLoopbackBase(base string) bool {
	u, err := url.Parse(base)
	return err == nil && isLoopback(u.Hostname())
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// MaxRetryAfter caps a server's Retry-After, so a bad or hostile answer cannot park the agent for days.
const MaxRetryAfter = 24 * time.Hour

func retryAfter(h string) time.Duration {
	s, err := strconv.ParseInt(strings.TrimSpace(h), 10, 64)
	if err != nil || s <= 0 {
		return 0
	}
	if s > int64(MaxRetryAfter/time.Second) {
		return MaxRetryAfter
	}
	return time.Duration(s) * time.Second
}

// CheckLinks verifies that a share answer's links point at the API's own origin and paths, so a tampered
// answer cannot make the CLI print someone else's URL as "your result" or "delete link".
func (c *Client) CheckLinks(r ShareResponse) error {
	b, err := url.Parse(c.Base)
	if err != nil {
		return err
	}
	for _, l := range []struct{ name, raw, prefix string }{{"url", r.URL, "/r/"}, {"deleteUrl", r.DeleteURL, "/api/v1/results/"}} {
		u, err := url.Parse(l.raw)
		if err != nil || u.Scheme != b.Scheme || !strings.EqualFold(u.Host, b.Host) || !strings.HasPrefix(u.Path, l.prefix) || u.User != nil {
			return fmt.Errorf("share answer has an unexpected %s; not printing it", l.name)
		}
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	return c.doAuth(ctx, method, path, body, out, false)
}

// doAuth is do with, when auth is set, the agent token or the install key.
func (c *Client) doAuth(ctx context.Context, method, path string, body []byte, out any, auth bool) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.UserAgent())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path == "/api/v1/classify" && StatsOff() {
		req.Header.Set("X-Exitdial-Stats", "off")
	}
	if auth {
		switch {
		case c.Token != "":
			req.Header.Set("Authorization", "Bearer "+c.Token)
		case c.InstallKey != "":
			req.Header.Set("X-Install-Key", c.InstallKey)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode/100 != 2 {
		// the service's own explanation when it sends one ({"error": code, "message": text}), else the start of the body
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &e) == nil && e.Message != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(truncate(e.Message, 600)))
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(truncate(string(b), 160)))
	}
	return json.Unmarshal(b, out)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Whoami calls GET /api/v1/whoami.
func (c *Client) Whoami(ctx context.Context) (report.IP, error) {
	var w struct {
		report.IP
		InstallKey string `json:"installKey"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/whoami", nil, &w)
	if err == nil && c.InstallKey == "" && installKeyRe.MatchString(w.InstallKey) {
		c.InstallKey = w.InstallKey
	}
	return w.IP, err
}

var installKeyRe = regexp.MustCompile(`^ik1\.[0-9a-f]{18}\.[0-9a-f]{16}$`)

// ValidInstallKey reports whether k looks like a key from whoami (stored keys are checked before use).
func ValidInstallKey(k string) bool { return installKeyRe.MatchString(k) }

// Plan calls GET /api/v1/plan and returns the signed envelope as received (plan.Open verifies it). Without a token
// the service sends a sample of the plan; only names the services the run needs beyond it (?only=).
func (c *Client) Plan(ctx context.Context, only []string) ([]byte, error) {
	var raw json.RawMessage
	path := "/api/v1/plan"
	if c.Token == "" && len(only) > 0 {
		path += "?only=" + url.QueryEscape(strings.Join(only, ","))
	}
	if err := c.doAuth(ctx, http.MethodGet, path, nil, &raw, true); err != nil {
		return nil, err
	}
	return raw, nil
}

// ClassifyRequest is the body of POST /api/v1/classify.
type ClassifyRequest struct {
	V        int               `json:"v"`
	IP       string            `json:"ip"`
	Country  string            `json:"country,omitempty"`
	Services []plan.ServiceObs `json:"services"`
}

// Classify calls POST /api/v1/classify. The answer must hold exactly one result per service sent, with known
// statuses; anything else is refused rather than shown.
func (c *Client) Classify(ctx context.Context, r ClassifyRequest) ([]check.Result, error) {
	r.V = 1
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out struct {
		Results []check.Result `json:"results"`
	}
	if err := c.doAuth(ctx, http.MethodPost, "/api/v1/classify", b, &out, true); err != nil {
		return nil, err
	}
	if len(out.Results) != len(r.Services) {
		return nil, fmt.Errorf("classify answered %d results for %d services", len(out.Results), len(r.Services))
	}
	for i, res := range out.Results {
		if res.ID != r.Services[i].ID || !check.ValidStatus(res.Status) {
			return nil, errors.New("classify answer not understood")
		}
		if res.Confidence != check.Confirmed && res.Confidence != check.Signal {
			out.Results[i].Confidence = check.Signal
		}
		out.Results[i].Detail = check.Clip(res.Detail, check.MaxDetail)
		if reg := strings.ToUpper(res.Region); len(reg) == 2 && reg[0] >= 'A' && reg[0] <= 'Z' && reg[1] >= 'A' && reg[1] <= 'Z' {
			out.Results[i].Region = reg
		} else {
			out.Results[i].Region = ""
		}
	}
	return out.Results, nil
}

// ShareResponse is the reply of POST /api/v1/results.
type ShareResponse struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	DeleteURL string `json:"deleteUrl"`
}

// Share calls POST /api/v1/results.
func (c *Client) Share(ctx context.Context, doc report.Document) (ShareResponse, error) {
	b, err := json.Marshal(doc)
	if err != nil {
		return ShareResponse{}, err
	}
	var r ShareResponse
	err = c.do(ctx, http.MethodPost, "/api/v1/results", b, &r)
	return r, err
}

// IngestResponse is the reply of POST /api/v1/ingest.
type IngestResponse struct {
	Accepted bool `json:"accepted"`
	Services int  `json:"services"`
	Changes  int  `json:"changes"`
}

// Error is a non-2xx API answer: {"error": code, "message": text}.
type Error struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration // from the Retry-After header, 0 if absent
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

// Ingest posts one agent run with the monitor's agent token (POST /api/v1/ingest).
// A non-2xx answer is returned as *Error. The token is only sent in the
// Authorization header and never appears in errors.
func (c *Client) Ingest(ctx context.Context, token string, doc report.Document) (IngestResponse, error) {
	b, err := report.Encode(doc)
	if err != nil {
		return IngestResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/api/v1/ingest", bytes.NewReader(b))
	if err != nil {
		return IngestResponse{}, err
	}
	ua := *c
	ua.Mode = ModeAgent // ingest is only ever sent by the agent
	req.Header.Set("User-Agent", ua.UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return IngestResponse{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode}
		var j struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &j) == nil {
			e.Code, e.Message = j.Error, truncate(j.Message, 200)
		} else {
			e.Message = truncate(strings.TrimSpace(string(body)), 160)
		}
		e.RetryAfter = retryAfter(resp.Header.Get("Retry-After"))
		return IngestResponse{}, e
	}
	var r IngestResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return IngestResponse{}, fmt.Errorf("ingest answer not understood: %w", err)
	}
	return r, nil
}

// apiError turns a non-2xx answer into *Error.
func apiError(resp *http.Response, body []byte) *Error {
	e := &Error{Status: resp.StatusCode}
	var j struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &j) == nil && (j.Error != "" || j.Message != "") {
		e.Code, e.Message = truncate(j.Error, 40), truncate(j.Message, 200)
	} else {
		e.Message = truncate(strings.TrimSpace(string(body)), 160)
	}
	e.RetryAfter = retryAfter(resp.Header.Get("Retry-After"))
	return e
}

// send makes an agent request with the given bearer credential and returns the status, body and headers.
func (c *Client) send(ctx context.Context, method, path, bearer string, body []byte, hdr map[string]string, limit int64) (*http.Response, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return nil, nil, err
	}
	ua := *c
	ua.Mode = ModeAgent
	req.Header.Set("User-Agent", ua.UserAgent())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > limit {
		return nil, nil, fmt.Errorf("answer from %s is larger than %d bytes", path, limit)
	}
	return resp, b, nil
}

// EnrollRequest is the body of POST /api/v1/agent/enroll.
type EnrollRequest struct {
	Key      string `json:"key"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	OS       string `json:"os,omitempty"`
}

// EnrollResponse is its 201 answer: Token is the exit's own credential, shown once.
type EnrollResponse struct {
	AgentID string `json:"agentId"`
	Token   string `json:"token"`
	Label   string `json:"label"`
}

var agentCredRe = regexp.MustCompile(`^eda_[A-Za-z0-9_-]{43}$`)

// IsAgentCredential reports whether tok is an enrolled exit's credential (eda_), as opposed to a monitor token.
func IsAgentCredential(tok string) bool { return agentCredRe.MatchString(tok) }

// Enroll trades an enrollment key for the exit's credential. A non-2xx answer is *Error.
func (c *Client) Enroll(ctx context.Context, r EnrollRequest) (EnrollResponse, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return EnrollResponse{}, err
	}
	resp, body, err := c.send(ctx, http.MethodPost, "/api/v1/agent/enroll", "", b, nil, 64<<10)
	if err != nil {
		return EnrollResponse{}, err
	}
	if resp.StatusCode/100 != 2 {
		return EnrollResponse{}, apiError(resp, body)
	}
	var out EnrollResponse
	if json.Unmarshal(body, &out) != nil || !agentCredRe.MatchString(out.Token) {
		return EnrollResponse{}, errors.New("enroll answer not understood")
	}
	if !labelRe.MatchString(out.Label) {
		out.Label = ""
	}
	return out, nil
}

var labelRe = regexp.MustCompile(`^[A-Za-z0-9._ -]{1,80}$`)

// AgentConfig calls GET /api/v1/agent/config with If-None-Match. It returns the status and, for 200, the answer
// as received (remote.Open verifies it). err is a network or size error.
func (c *Client) AgentConfig(ctx context.Context, credential, etag string) (int, remote.Response, error) {
	hdr := map[string]string{}
	if etag != "" {
		hdr["If-None-Match"] = etag
	}
	resp, body, err := c.send(ctx, http.MethodGet, "/api/v1/agent/config", credential, nil, hdr, remote.MaxBody)
	if err != nil {
		return 0, remote.Response{}, err
	}
	var date int64 // the server's clock, for config freshness (AGENT-CONFIG §5.1)
	if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		date = t.Unix()
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, remote.Response{Date: date}, nil
	}
	return 200, remote.Response{
		Date:     date,
		Body:     body,
		Sig:      strings.TrimSpace(resp.Header.Get(remote.SigHeader)),
		KID:      strings.TrimSpace(resp.Header.Get(remote.KeyHeader)),
		ETag:     truncate(strings.TrimSpace(resp.Header.Get("ETag")), 200),
		Unsigned: resp.Header.Get(remote.UnsignedHeader) == "1",
	}, nil
}

// TestResult posts one test request's result (POST /api/v1/agent/test-result) and returns the status.
func (c *Client) TestResult(ctx context.Context, credential, id string, r check.Result) (int, error) {
	type result struct {
		Status     check.Status     `json:"status"`
		Confidence check.Confidence `json:"confidence"`
		Detail     string           `json:"detail"`
		LatencyMs  int64            `json:"latencyMs"`
		Region     string           `json:"region"`
	}
	conf := r.Confidence
	if conf != check.Confirmed {
		conf = check.Signal
	}
	region := strings.ToUpper(r.Region)
	if len(region) != 2 || region[0] < 'A' || region[0] > 'Z' || region[1] < 'A' || region[1] > 'Z' {
		region = ""
	}
	b, err := json.Marshal(struct {
		ID     string `json:"id"`
		Result result `json:"result"`
	}{id, result{r.Status, conf, check.Clip(report.ScrubIPs(r.Detail), check.MaxDetail), min(max(r.LatencyMs, 0), 600000), region}})
	if err != nil {
		return 0, err
	}
	resp, _, err := c.send(ctx, http.MethodPost, "/api/v1/agent/test-result", credential, b, nil, 64<<10)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}
