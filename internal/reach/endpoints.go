package reach

// Customer endpoints: the agent measures what the service assigns to this exit.
// Every request is checked here before it goes to Globalping; a request that fails a check is skipped, never sent.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"exitdial.com/checker/internal/api"
)

// ProbeZone is the zone of the responder's nonce names: <nonce>.probe.exitdial.com (§4, the UDP check).
const ProbeZone = "probe.exitdial.com"

// endpointMaxWait is how long one endpoint measurement may take to finish (§6: at most 90 s).
const endpointMaxWait = 90 * time.Second

// checkTypes is the Globalping type each check uses (§3).
var checkTypes = map[string]string{"tcp": "ping", "http": "http", "cut": "http", "udp": "dns", "dns": "dns"}

// endpointChecks lists the checks each kind may carry (§2).
var endpointChecks = map[string][]string{
	"exit": {"tcp", "http", "cut", "udp"},
	"host": {"dns", "tcp", "http"},
}

// ValidateEndpointRequest checks one Globalping request of an endpoint (§6) and returns how many probes it asks for.
// kind and target are the endpoint's; self is this exit's own address; req is the request as the service sent it.
func ValidateEndpointRequest(kind, target string, self netip.Addr, req map[string]any) (int, error) {
	if !self.IsValid() || !PublicAddr(self) {
		return 0, errors.New("this exit's own address is not public")
	}
	typ, _ := req["type"].(string)
	switch typ {
	case "ping", "dns", "http":
	default:
		return 0, fmt.Errorf("type %q is not allowed", typ)
	}
	probes, err := countProbes(req["locations"])
	if err != nil {
		return 0, err
	}
	opts := map[string]any{}
	if v, ok := req["measurementOptions"]; ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return 0, errors.New("measurementOptions must be an object")
		}
		opts = m
	}
	tgt, _ := req["target"].(string)
	switch kind {
	case "exit":
		if target != self.String() {
			return 0, errors.New("endpoint is not this exit")
		}
		if typ == "dns" {
			resolver, _ := opts["resolver"].(string)
			if ra, err := netip.ParseAddr(resolver); err != nil || ra != self {
				return 0, errors.New("dns resolver is not this exit")
			}
			if !inProbeZone(tgt) {
				return 0, fmt.Errorf("dns name %q is outside %s", tgt, ProbeZone)
			}
		} else if tgt != self.String() {
			return 0, errors.New("target is not this exit")
		}
	case "host":
		if _, err := netip.ParseAddr(target); err == nil {
			return 0, errors.New("endpoint host is an IP address")
		}
		if _, err := netip.ParseAddr(tgt); err == nil {
			return 0, errors.New("target is an IP address")
		}
		if tgt != target {
			return 0, errors.New("target is not the endpoint's host")
		}
		if _, ok := opts["resolver"]; ok {
			return 0, errors.New("a host check uses the probe's own resolver")
		}
	default:
		return 0, fmt.Errorf("endpoint kind %q is not allowed", kind)
	}
	return probes, nil
}

// countProbes sums locations[].limit (default 1 each) and refuses more than MaxAnonProbes.
func countProbes(v any) (int, error) {
	if _, isStr := v.(string); isStr {
		return 0, errors.New("locations must be an array; reusing a measurement id is refused")
	}
	locs, ok := v.([]any)
	if !ok || len(locs) == 0 {
		return 0, errors.New("locations must be a non-empty array")
	}
	total := 0
	for _, l := range locs {
		m, ok := l.(map[string]any)
		if !ok {
			return 0, errors.New("each location must be an object")
		}
		n := 1
		if lim, ok := m["limit"]; ok {
			f, isNum := lim.(float64)
			if !isNum || f != float64(int(f)) || f < 1 || f > MaxAnonProbes {
				return 0, errors.New("location limit must be a whole number from 1 to 50")
			}
			n = int(f)
		}
		total += n
	}
	if total > MaxAnonProbes {
		return 0, fmt.Errorf("%d probes asked; at most %d", total, MaxAnonProbes)
	}
	return total, nil
}

func inProbeZone(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	return strings.HasSuffix(n, "."+ProbeZone) && len(n) > len(ProbeZone)+1
}

// EndpointRun is one pass over the endpoints the service assigned to this exit.
type EndpointRun struct {
	Self       netip.Addr
	Budget     int // Globalping probes this run may start in total
	Globalping Globalping
	// Upload sends the runs of one endpoint (POST /api/v1/reach/endpoints).
	Upload func(ctx context.Context, u api.ReachEndpointsUpload) (api.ReachEndpointsResponse, error)
	Log    *slog.Logger
}

// EndpointSummary counts what one pass did.
type EndpointSummary struct {
	Measured int // checks that finished on Globalping
	Skipped  int // checks refused by validation, over the budget, or failed
	Uploaded int // endpoints whose runs were accepted
	Probes   int // probes started
}

// RunEndpoints measures each endpoint's checks in order, then uploads one endpoint's runs at a time. A check that is
// invalid, over the budget or fails is skipped with a log line; the others go on. Only ctx ending stops the pass.
func RunEndpoints(ctx context.Context, run EndpointRun, eps []api.ReachEndpoint) (EndpointSummary, error) {
	log := run.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	gp := run.Globalping
	if gp.MaxWait <= 0 {
		gp.MaxWait = endpointMaxWait
	}
	var sum EndpointSummary
	for _, ep := range eps {
		if err := ctx.Err(); err != nil {
			return sum, err
		}
		var runs []api.ReachEndpointRun
		for _, c := range ep.Checks {
			if err := ctx.Err(); err != nil {
				return sum, err
			}
			probes, err := validateCheck(ep, c, run.Self)
			if err != nil {
				sum.Skipped++
				log.Info("reach endpoints: check skipped", "endpoint", ep.ID, "check", c.Check, "reason", err.Error())
				continue
			}
			if sum.Probes+probes > run.Budget {
				sum.Skipped++
				log.Info("reach endpoints: check skipped, over this run's budget", "endpoint", ep.ID, "check", c.Check, "probes", probes, "budget", run.Budget)
				continue
			}
			sum.Probes += probes
			id, err := gp.Create(ctx, c.Request)
			if err != nil {
				sum.Skipped++
				log.Warn("reach endpoints: measurement not started", "endpoint", ep.ID, "check", c.Check, "err", err.Error())
				continue
			}
			if _, err := gp.Wait(ctx, id); err != nil {
				sum.Skipped++
				log.Warn("reach endpoints: measurement failed", "endpoint", ep.ID, "check", c.Check, "err", err.Error())
				continue
			}
			sum.Measured++
			runs = append(runs, api.ReachEndpointRun{Check: c.Check, Provider: "globalping", ID: id})
		}
		if len(runs) == 0 {
			continue
		}
		resp, err := run.Upload(ctx, api.ReachEndpointsUpload{Schema: 1, IP: api.ReachIP{Address: run.Self.String()}, Endpoint: ep.ID, Runs: runs})
		if err != nil {
			log.Warn("reach endpoints: upload refused", "endpoint", ep.ID, "err", err.Error())
			continue
		}
		sum.Uploaded++
		log.Info("reach endpoints: posted", "endpoint", ep.ID, "accepted", resp.Accepted, "changes", resp.Changes)
		for _, n := range resp.Notes {
			log.Info("reach endpoints: " + n)
		}
	}
	return sum, nil
}

// validateCheck applies the check-level rules (the check's name against its kind, its Globalping type) and then the
// request rules. It returns the probes the check asks for.
func validateCheck(ep api.ReachEndpoint, c api.ReachEndpointCheck, self netip.Addr) (int, error) {
	allowed := false
	for _, name := range endpointChecks[ep.Kind] {
		if name == c.Check {
			allowed = true
		}
	}
	if !allowed {
		return 0, fmt.Errorf("check %q is not offered for kind %q", c.Check, ep.Kind)
	}
	var req map[string]any
	if err := json.Unmarshal(c.Request, &req); err != nil || req == nil {
		return 0, errors.New("request is not an object")
	}
	if typ, _ := req["type"].(string); typ != checkTypes[c.Check] {
		return 0, fmt.Errorf("check %q needs type %q", c.Check, checkTypes[c.Check])
	}
	return ValidateEndpointRequest(ep.Kind, ep.Target, self, req)
}
