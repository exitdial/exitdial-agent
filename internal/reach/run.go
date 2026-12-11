package reach

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Country verdicts. The cloud uses the same words.
const (
	Reachable   = "reachable"   // every target answered as itself
	Partial     = "partial"     // some did
	Interfered  = "interfered"  // none did, and at least one connection was cut or answered by something else
	Unreachable = "unreachable" // none did, and nothing answered at all (silence or no route)
	Unknown     = "unknown"     // nothing to go on
)

// Country is the verdict for one country.
type Country struct {
	CC      string `json:"cc"`
	Verdict string `json:"verdict"`
	OK      int    `json:"ok"`
	Total   int    `json:"total"`
	RTTms   int    `json:"rttMs,omitempty"` // median TCP connect time of the targets that answered
	// Detail names the outcomes of the targets that did not answer, e.g. "reset 2, timeout 1".
	Detail string `json:"detail,omitempty"`
	// Nets splits the country by the targets' networks (Options.Nets, agent --reach-v2): one network cut while
	// another answers points at that network, not the country.
	Nets []Net `json:"nets,omitempty"`
}

// Net is one network (ASN) inside a country.
type Net struct {
	ASN     int    `json:"asn"`
	Verdict string `json:"verdict"`
	OK      int    `json:"ok"`
	Total   int    `json:"total"`
}

// FoldNets folds one country's results per network, sorted by ASN. Results without an ASN are left out.
func FoldNets(cc string, rs []TargetResult) []Net {
	by := map[int][]TargetResult{}
	for _, r := range rs {
		if r.ASN > 0 {
			by[r.ASN] = append(by[r.ASN], r)
		}
	}
	out := make([]Net, 0, len(by))
	for asn, g := range by {
		c := Fold(cc, g)
		out = append(out, Net{ASN: asn, Verdict: c.Verdict, OK: c.OK, Total: c.Total})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ASN < out[j].ASN })
	return out
}

// Fold turns one country's target results into its verdict.
func Fold(cc string, rs []TargetResult) Country {
	c := Country{CC: cc, Total: len(rs)}
	counts := map[Outcome]int{}
	var rtts []int
	for _, r := range rs {
		counts[r.Verdict]++
		if r.Verdict == OK {
			c.OK++
			if r.RTTms > 0 {
				rtts = append(rtts, r.RTTms)
			}
		}
	}
	if len(rtts) > 0 {
		sort.Ints(rtts)
		c.RTTms = rtts[len(rtts)/2]
	}
	var parts []string
	for _, o := range []Outcome{Tampered, Reset, Refused, Timeout, NoRoute, Failed} {
		if counts[o] > 0 {
			parts = append(parts, string(o)+" "+strconv.Itoa(counts[o]))
		}
	}
	c.Detail = strings.Join(parts, ", ")
	switch {
	case c.Total == 0:
		c.Verdict = Unknown
	case c.OK == c.Total:
		c.Verdict = Reachable
	case c.OK > 0:
		c.Verdict = Partial
	case counts[Tampered]+counts[Reset]+counts[Refused] > 0:
		c.Verdict = Interfered
	case counts[Timeout]+counts[NoRoute] == c.Total:
		c.Verdict = Unreachable
	default:
		c.Verdict = Unknown
	}
	return c
}

// Options for Outbound.
type Options struct {
	Countries   []string // empty = every country in the list
	PerCountry  int      // targets per country, default 2
	Concurrency int      // default 16
	Prober      Prober
	Targets     []Target // default Targets()
	Nets        bool     // also fold per network (Country.Nets)
}

// Result of one outbound run.
type Result struct {
	Countries []Country      `json:"countries"`
	Targets   []TargetResult `json:"-"` // kept local: per-target detail stays on the server
	Took      time.Duration  `json:"-"`
}

// ErrNoConnectivity means no control target answered: the problem is this server's own connection.
var ErrNoConnectivity = errors.New("no control target answered; this server's own connection looks down, so no country verdict was made")

// Outbound probes the control countries first, then the rest, and folds the results per country.
func Outbound(ctx context.Context, o Options) (Result, error) {
	start := time.Now()
	all := o.Targets
	if all == nil {
		var err error
		if all, err = Targets(); err != nil {
			return Result{}, err
		}
	}
	if o.PerCountry <= 0 {
		o.PerCountry = 2
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 16
	}
	controls := probeAll(ctx, o.Prober, Select(all, ControlCountries, 1), o.Concurrency)
	alive := false
	for _, r := range controls {
		if r.Verdict == OK {
			alive = true
		}
	}
	if !alive {
		return Result{Targets: controls, Took: time.Since(start)}, ErrNoConnectivity
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	rs := probeAll(ctx, o.Prober, Select(all, o.Countries, o.PerCountry), o.Concurrency)
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	by := map[string][]TargetResult{}
	for _, r := range rs {
		by[r.CC] = append(by[r.CC], r)
	}
	ccs := make([]string, 0, len(by))
	for cc := range by {
		ccs = append(ccs, cc)
	}
	sort.Strings(ccs)
	out := Result{Targets: rs}
	for _, cc := range ccs {
		c := Fold(cc, by[cc])
		if o.Nets {
			c.Nets = FoldNets(cc, by[cc])
		}
		out.Countries = append(out.Countries, c)
	}
	out.Took = time.Since(start)
	return out, nil
}

func probeAll(ctx context.Context, p Prober, ts []Target, conc int) []TargetResult {
	out := make([]TargetResult, len(ts))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, t := range ts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				out[i] = TargetResult{CC: t.CC, Host: t.Host, ASN: t.ASN, TCP: Skipped, TLS: Skipped, HTTP: Skipped, Verdict: Failed}
				return
			}
			defer func() { <-sem }()
			out[i] = p.Probe(ctx, t)
		}()
	}
	wg.Wait()
	return out
}
