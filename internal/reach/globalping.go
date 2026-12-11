package reach

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// GlobalpingAPI is Globalping's public API (https://globalping.io). Anonymous use is limited per source address
// (250 tests an hour, 50 probes a measurement at the time of writing); a token raises that.
const GlobalpingAPI = "https://api.globalping.io/v1"

// MaxAnonProbes is the largest anonymous measurement.
const MaxAnonProbes = 50

// InboundCountries is the default spread: every region, including the countries known for national filtering.
// The cloud keeps the same list.
var InboundCountries = []string{
	"US", "CA", "BR", "AR", "MX", "GB", "DE", "FR", "NL", "PL", "IT", "ES", "SE", "UA", "RU", "TR", "KZ", "AE", "SA", "IR",
	"IN", "PK", "CN", "HK", "JP", "KR", "SG", "ID", "VN", "AU", "ZA", "EG", "NG", "KE",
}

var measurementID = regexp.MustCompile(`^[A-Za-z0-9]{8,64}$`)

// Globalping creates a ping measurement against this server's own address and waits for it.
type Globalping struct {
	Base      string // default GlobalpingAPI
	Token     string // optional; the customer's own Globalping token
	HTTP      *http.Client
	UserAgent string
	Poll      time.Duration // default 1 s (Globalping asks for at least 500 ms between polls)
	MaxWait   time.Duration // default 60 s
	Sleep     func(ctx context.Context, d time.Duration) error
}

// Measurement is the part of Globalping's answer the agent reads.
type Measurement struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Status  string `json:"status"`
	Target  string `json:"target"`
	Results []struct {
		Probe struct {
			Country string `json:"country"`
			ASN     int    `json:"asn"`
		} `json:"probe"`
		Result struct {
			Status        string `json:"status"`
			FailureSource string `json:"failureSource"`
			Stats         struct {
				Total int `json:"total"`
				Rcv   int `json:"rcv"`
			} `json:"stats"`
		} `json:"result"`
	} `json:"results"`
}

// InboundRequest is the body of POST /measurements: one probe per country, 3 packets, ICMP or a TCP port.
func InboundRequest(self netip.Addr, countries []string, port int) (map[string]any, error) {
	if !self.IsValid() || !PublicAddr(self) {
		return nil, errors.New("inbound: this server's own address is not a public address")
	}
	var locs []map[string]any
	seen := map[string]bool{}
	for _, c := range countries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if ccRe.MatchString(c) && !seen[c] {
			seen[c] = true
			locs = append(locs, map[string]any{"country": c, "limit": 1})
		}
	}
	if len(locs) == 0 {
		return nil, errors.New("inbound: no countries")
	}
	if len(locs) > MaxAnonProbes {
		locs = locs[:MaxAnonProbes]
	}
	opts := map[string]any{"packets": 3}
	if port > 0 {
		if port > 65535 {
			return nil, fmt.Errorf("inbound: bad port %d", port)
		}
		opts["protocol"], opts["port"] = "TCP", port
	}
	return map[string]any{"type": "ping", "target": self.String(), "locations": locs, "measurementOptions": opts, "inProgressUpdates": false}, nil
}

func (g Globalping) defaults() Globalping {
	if g.Base == "" {
		g.Base = GlobalpingAPI
	}
	if g.HTTP == nil {
		g.HTTP = &http.Client{Timeout: 15 * time.Second}
	}
	if g.Poll < 500*time.Millisecond {
		g.Poll = time.Second
	}
	if g.MaxWait <= 0 {
		g.MaxWait = time.Minute
	}
	if g.Sleep == nil {
		g.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	return g
}

// Measure measures self (this server's own public address) and returns the finished measurement.
// The target is never anything but self.
func (g Globalping) Measure(ctx context.Context, self netip.Addr, countries []string, port int) (Measurement, error) {
	body, err := InboundRequest(self, countries, port)
	if err != nil {
		return Measurement{}, err
	}
	id, err := g.Create(ctx, body)
	if err != nil {
		return Measurement{}, err
	}
	m, err := g.Wait(ctx, id)
	if err != nil {
		return Measurement{}, err
	}
	if m.Target != self.String() {
		return Measurement{}, errors.New("inbound: the measurement's target is not this server")
	}
	return m, nil
}

// Create starts a measurement from any request body (POST /measurements) and returns its id. The body is marshalled
// as it is; callers validate it first.
func (g Globalping) Create(ctx context.Context, body any) (string, error) {
	g = g.defaults()
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := g.do(ctx, http.MethodPost, "/measurements", b, &created); err != nil {
		return "", err
	}
	if !measurementID.MatchString(created.ID) {
		return "", errors.New("inbound: Globalping returned no measurement id")
	}
	return created.ID, nil
}

// Wait polls a measurement (the first poll after Poll, so never sooner than 500 ms) until it is finished, and fails
// after MaxWait.
func (g Globalping) Wait(ctx context.Context, id string) (Measurement, error) {
	g = g.defaults()
	if !measurementID.MatchString(id) {
		return Measurement{}, errors.New("inbound: bad measurement id")
	}
	deadline := time.Now().Add(g.MaxWait)
	for {
		if err := g.Sleep(ctx, g.Poll); err != nil {
			return Measurement{}, err
		}
		var m Measurement
		if err := g.do(ctx, http.MethodGet, "/measurements/"+id, nil, &m); err != nil {
			return Measurement{}, err
		}
		if m.Status == "finished" {
			return m, nil
		}
		if time.Now().After(deadline) {
			return Measurement{}, fmt.Errorf("inbound: measurement %s did not finish in %s", id, g.MaxWait)
		}
	}
}

func (g Globalping) do(ctx context.Context, method, path string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.Base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if g.UserAgent != "" {
		req.Header.Set("User-Agent", g.UserAgent)
	}
	if g.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.Token)
	}
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("inbound: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode == http.StatusTooManyRequests {
		return errors.New("inbound: Globalping's hourly limit for this address is used up; the next run tries again")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("inbound: Globalping answered HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(b, out)
}

// FoldInbound turns a measurement into per-country verdicts, the same way the cloud does
// (the service folds them the same way): only for showing them locally; the cloud recomputes.
func FoldInbound(m Measurement) []Country {
	type acc struct{ ok, n int }
	by := map[string]*acc{}
	for _, r := range m.Results {
		cc := strings.ToUpper(r.Probe.Country)
		if !ccRe.MatchString(cc) {
			continue
		}
		counted := r.Result.Status == "finished" || (r.Result.Status == "failed" && r.Result.FailureSource == "target")
		if !counted {
			continue
		}
		a := by[cc]
		if a == nil {
			a = &acc{}
			by[cc] = a
		}
		a.n++
		if r.Result.Stats.Rcv > 0 {
			a.ok++
		}
	}
	// no reply from any country: the server drops pings or the port is closed, not a worldwide filter
	silent := len(by) > 0
	for _, a := range by {
		if a.ok > 0 {
			silent = false
		}
	}
	var out []Country
	for cc, a := range by {
		c := Country{CC: cc, OK: a.ok, Total: a.n}
		switch {
		case silent:
			c.Verdict, c.Detail = Unknown, "no reply from any country"
		case a.ok == a.n:
			c.Verdict = Reachable
		case a.ok > 0:
			c.Verdict = Partial
		default:
			c.Verdict = Unreachable
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CC < out[j].CC })
	return out
}
