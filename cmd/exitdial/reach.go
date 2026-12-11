package main

// Reachability per country: `exitdial reach` for a one-off look, and the agent's
// --reach loop that uploads runs for this server's own exit.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/reach"
)

// ReachPreviewEnv must be "1" for `exitdial reach`: outbound probes RIPE Atlas anchors, which stays off until the
// RIPE NCC agrees. The agent's --reach asks the service instead.
const ReachPreviewEnv = "EXITDIAL_REACH_PREVIEW"

// GlobalpingTokenEnv optionally carries the customer's own Globalping token (higher limits than anonymous use).
const GlobalpingTokenEnv = "EXITDIAL_GLOBALPING_TOKEN"

// reachTesting replaces the network in tests.
var reachTesting struct {
	Prober     *reach.Prober
	Globalping *reach.Globalping
	Targets    []reach.Target
}

func reachOptions(countries string, perCountry int) reach.Options {
	o := reach.Options{PerCountry: perCountry, Targets: reachTesting.Targets}
	if countries != "" {
		o.Countries = strings.Split(countries, ",")
	}
	if reachTesting.Prober != nil {
		o.Prober = *reachTesting.Prober
	} else {
		o.Prober = reach.Prober{UserAgent: brand.Name + "/" + version + " reach (+" + brand.Homepage + ")"}
	}
	return o
}

func globalping() reach.Globalping {
	if reachTesting.Globalping != nil {
		return *reachTesting.Globalping
	}
	return reach.Globalping{Token: strings.TrimSpace(os.Getenv(GlobalpingTokenEnv)), UserAgent: brand.Name + "/" + version + " (+" + brand.Homepage + ")"}
}

// runReach is `exitdial reach`: measure and print, nothing is uploaded.
func runReach(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reach", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		countries = fs.String("countries", "", "comma separated ISO country codes (default: every country with a reference target)")
		per       = fs.Int("per-country", 2, "reference targets per country (1-3)")
		inbound   = fs.Bool("inbound", false, "also measure into this server from other countries through Globalping (sends this server's address to Globalping, whose results are public)")
		port      = fs.Int("port", 0, "inbound: TCP port of this server to measure (default: ICMP ping)")
		asJSON    = fs.Bool("json", false, "print JSON")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if os.Getenv(ReachPreviewEnv) != "1" {
		fmt.Fprintln(stderr, "reachability is a preview and not switched on yet; set "+ReachPreviewEnv+"=1 to try it")
		return 2
	}
	if *per < 1 || *per > 3 {
		fmt.Fprintln(stderr, "--per-country must be 1, 2 or 3")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := reach.Outbound(ctx, reachOptions(*countries, *per))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	out := struct {
		Outbound []reach.Country `json:"outbound"`
		Inbound  []reach.Country `json:"inbound,omitempty"`
	}{Outbound: res.Countries}
	if *inbound {
		base, err := apiBase()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		self, err := ownIPv4(ctx, api.New(base, version, check.IPv4))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		m, err := globalping().Measure(ctx, self, reach.InboundCountries, *port)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		out.Inbound = reach.FoldInbound(m)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}
	printCountries(stdout, "From this server into each country", out.Outbound)
	if *inbound {
		printCountries(stdout, "Into this server from each country", out.Inbound)
	}
	return 0
}

func printCountries(w io.Writer, title string, cs []reach.Country) {
	up := 0
	for _, c := range cs {
		if c.Verdict == reach.Reachable || c.Verdict == reach.Partial {
			up++
		}
	}
	fmt.Fprintf(w, "%s: %d of %d countries answer\n", title, up, len(cs))
	for _, c := range cs {
		if c.Verdict == reach.Reachable {
			continue
		}
		line := fmt.Sprintf("  %s  %-11s %d/%d", c.CC, c.Verdict, c.OK, c.Total)
		if c.Detail != "" {
			line += "  " + c.Detail
		}
		fmt.Fprintln(w, line)
	}
}

func ownIPv4(ctx context.Context, a *api.Client) (netip.Addr, error) {
	return ownAddr(ctx, a, false)
}

// ownAddr asks whoami for this server's address in one family (a must be forced to that family).
func ownAddr(ctx context.Context, a *api.Client, v6 bool) (netip.Addr, error) {
	ip, err := a.Whoami(ctx)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("own address unknown: %w", err)
	}
	self, err := netip.ParseAddr(ip.Address)
	switch {
	case err != nil:
		return netip.Addr{}, errors.New("own address unknown")
	case v6 && (!self.Is6() || self.Is4In6()):
		return netip.Addr{}, errors.New("no public IPv6 address")
	case !v6 && !self.Is4():
		return netip.Addr{}, errors.New("reachability needs this server's public IPv4 address")
	}
	return self, nil
}

// reachConfig is the agent's --reach setup.
type reachConfig struct {
	Every     time.Duration
	Inbound   bool
	Port      int
	Countries string
	Token     string
	API       *api.Client // whoami and upload; with V2 it is forced to IPv4
	// V2 turns on the preview features (agent --reach-v2): the signed target list from the cloud, an IPv6 run
	// through API6, and per-network detail.
	V2    bool
	API6  *api.Client // forced to IPv6; nil = no IPv6 run
	Dir   string      // state directory, for the cached target list
	Log   *slog.Logger
	Once  bool
	Sleep func(ctx context.Context, d time.Duration) error
}

// MinReachEvery is the shortest --reach-every; the cloud enforces the plan's own minimum on top.
const MinReachEvery = time.Hour

// reachLoop runs reachability every rc.Every (plus up to 10% jitter) until ctx ends. The first run waits a few
// minutes, so the ordinary run has registered this exit first. Errors are logged; the loop never stops the agent.
func reachLoop(ctx context.Context, rc reachConfig) {
	if rc.Sleep == nil {
		rc.Sleep = func(ctx context.Context, d time.Duration) error {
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
	if !rc.Once && rc.Sleep(ctx, 3*time.Minute+time.Duration(rand.Float64()*float64(2*time.Minute))) != nil {
		return
	}
	for {
		reachOnce(ctx, rc)
		if rc.Once || rc.Sleep(ctx, rc.Every+time.Duration(rand.Float64()*float64(rc.Every/10))) != nil {
			return
		}
	}
}

func reachOnce(ctx context.Context, rc reachConfig) {
	var (
		loaded  bool
		targets []reach.Target
		ok      = true
	)
	// the signed list is fetched only when some family may run outbound
	load := func() ([]reach.Target, bool) {
		if !rc.V2 || loaded {
			return targets, ok
		}
		loaded = true
		tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		ts, from, err := reach.TargetSource{Fetch: rc.API.ReachTargets, Dir: rc.Dir}.Load(tctx)
		cancel()
		if ts == nil {
			rc.Log.Warn("reach: no target list", "err", errString(err))
			ok = false
			return nil, false
		}
		if err != nil {
			rc.Log.Info("reach: signed target list not used", "err", err.Error(), "using", from)
		}
		targets = ts
		return targets, true
	}
	reachFamily(ctx, rc, rc.API, false, load)
	if rc.V2 && rc.API6 != nil {
		reachFamily(ctx, rc, rc.API6, true, func() ([]reach.Target, bool) {
			ts, ok := load()
			return reach.WithIPv6(ts), ok
		})
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// reachFamily measures and uploads one address family, as far as the service allows (GET /api/v1/reach/status).
// targets gives the list to probe (nil = the default list, IPv4 only), or false when there is none.
func reachFamily(ctx context.Context, rc reachConfig, a *api.Client, v6 bool, targets func() ([]reach.Target, bool)) {
	family := "IPv4"
	if v6 {
		family = "IPv6"
	}
	self, err := ownAddr(ctx, a, v6)
	if err != nil {
		if v6 {
			rc.Log.Info("reach: IPv6 skipped", "reason", err.Error())
		} else {
			rc.Log.Warn("reach: skipped", "err", err.Error())
		}
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	st, err := a.ReachStatus(sctx, rc.Token)
	cancel()
	if err != nil {
		rc.Log.Warn("reach: skipped, the service did not say what may run", "family", family, "err", err.Error())
		return
	}
	if !st.Outbound.Enabled {
		rc.Log.Info("reach: outbound not run", "family", family, "reason", st.Outbound.Reason)
	}
	if rc.Inbound && !st.Inbound.Enabled {
		rc.Log.Info("reach: inbound not run", "family", family, "reason", st.Inbound.Reason)
	}
	up := api.ReachUpload{Schema: 1, IP: api.ReachIP{Address: self.String()}}
	var res reach.Result
	err = nil
	if st.Outbound.Enabled {
		o := reachOptions(rc.Countries, 2)
		ts, ok := targets()
		if ts != nil {
			o.Targets = ts
		}
		o.Nets = rc.V2
		if v6 {
			o.Prober.Network = "tcp6"
		}
		switch {
		case !ok:
			err = errors.New("no target list")
		case v6 && len(o.Targets) == 0:
			err = errors.New("no reference target with an IPv6 address")
		default:
			res, err = reach.Outbound(ctx, o)
		}
	}
	switch {
	case !st.Outbound.Enabled:
	case errors.Is(err, reach.ErrNoConnectivity):
		rc.Log.Warn("reach: "+err.Error(), "family", family)
	case err != nil:
		rc.Log.Warn("reach: outbound failed", "family", family, "err", err.Error())
	default:
		up.Outbound = &api.ReachOutbound{Countries: res.Countries}
		n := 0
		for _, c := range res.Countries {
			if c.Verdict == reach.Reachable || c.Verdict == reach.Partial {
				n++
			}
		}
		rc.Log.Info("reach: outbound done", "family", family, "countries", len(res.Countries), "answering", n, "took", res.Took.Round(time.Second).String())
	}
	if rc.Inbound && st.Inbound.Enabled {
		m, err := globalping().Measure(ctx, self, inboundCountries(rc.Countries), rc.Port)
		if err != nil {
			rc.Log.Warn("reach: inbound failed", "family", family, "err", err.Error())
		} else {
			up.Inbound = &api.ReachInbound{Provider: "globalping", ID: m.ID}
		}
	}
	if up.Outbound == nil && up.Inbound == nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := a.PostReach(pctx, rc.Token, up)
	if err != nil {
		rc.Log.Warn("reach: upload refused", "family", family, "err", err.Error())
		return
	}
	rc.Log.Info("reach: posted", "family", family, "outbound", r.Accepted.Outbound, "inbound", r.Accepted.Inbound, "changes", r.Changes)
	for _, n := range r.Notes {
		rc.Log.Info("reach: " + n)
	}
}

func inboundCountries(list string) []string {
	if list == "" {
		return reach.InboundCountries
	}
	return strings.Split(list, ",")
}

// reachClient is an agent API client forced to one address family, so whoami and the upload come from the
// address being measured.
func reachClient(base, token string, fam check.Family) *api.Client {
	c := api.New(base, version, fam)
	c.Mode, c.Token = api.ModeAgent, token
	return c
}
