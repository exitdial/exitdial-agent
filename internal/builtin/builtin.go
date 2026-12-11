// Package builtin runs the built-in checks: it loads the signed plan (cached on disk), runs its steps with the
// plan executor and asks the classify API for the statuses (README «What runs where»). The binary holds no
// service rules: without the service it can still run custom checks, but not the built-in ones.
package builtin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/report"
)

// Refresh is how old a cached plan may get before a new one is fetched; an expired plan is never used.
const Refresh = 6 * time.Hour

// Loader fetches and caches plans.
type Loader struct {
	API *api.Client
	// Dir holds plan.json; empty = no cache.
	Dir string
	// Want names the services this run needs (--only): a cached sample without one of them is fetched again, and a
	// request without a token names them, so the sample includes them.
	Want []string
	Now  func() time.Time
}

func (l Loader) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Load returns a verified plan: the cached one while it is fresh, else a new one from the service. If the
// service cannot be reached, a cached plan that has not expired is used.
func (l Loader) Load(ctx context.Context) (*plan.Plan, error) {
	now := l.now()
	var cached *plan.Plan
	path := ""
	if l.Dir != "" {
		path = filepath.Join(l.Dir, "plan.json")
		if b, err := os.ReadFile(path); err == nil {
			if p, err := plan.Open(b, now); err == nil && l.serves(p) {
				cached = p
				if now.Before(time.Unix(p.Issued, 0).Add(Refresh)) {
					return p, nil
				}
			}
		}
	}
	b, err := l.API.Plan(ctx, l.Want)
	if err == nil {
		var p *plan.Plan
		if p, err = plan.Open(b, now); err == nil {
			if path != "" {
				_ = os.MkdirAll(l.Dir, 0o700)
				tmp := path + ".tmp"
				if os.WriteFile(tmp, b, 0o600) == nil {
					_ = os.Rename(tmp, path)
				}
			}
			return p, nil
		}
	}
	if cached != nil {
		return cached, nil
	}
	return nil, fmt.Errorf("cannot load the check plan: %w", err)
}

// serves reports whether a cached plan will do for this run: a full plan always (an id it lacks is unknown), a
// sample only while no key is set and it holds every wanted service.
func (l Loader) serves(p *plan.Plan) bool {
	if p.Scope == "" {
		return true
	}
	if l.API.Token != "" {
		return false
	}
	have := map[string]bool{}
	for _, s := range p.Services {
		have[s.ID] = true
	}
	for _, id := range l.Want {
		if !have[p.Canonical(strings.ToLower(strings.TrimSpace(id)))] {
			return false
		}
	}
	return true
}

// SampleNote is the line a run on a sample prints: how much of the plan it has and how to get the rest.
func SampleNote(p *plan.Plan) string {
	if p.Scope != "sample" {
		return ""
	}
	return fmt.Sprintf("note: without an account key the service sends %d of its %d built-in checks (add others with --only); "+
		"a free account's key gives all of them: sign in at %s/signin, then set %s=edk_… (on «Add servers»)", len(p.Services), p.Total, brand.Homepage, brand.KeyEnv)
}

// Packs lists the plan's pack names, sorted.
func Packs(p *plan.Plan) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range p.Services {
		if s.Pack != "" && !seen[s.Pack] {
			seen[s.Pack] = true
			out = append(out, s.Pack)
		}
	}
	sort.Strings(out)
	return out
}

// CheckPacks reports pack names the plan does not have.
func CheckPacks(p *plan.Plan, packs string) []string {
	have := map[string]bool{}
	for _, k := range Packs(p) {
		have[k] = true
	}
	var bad []string
	for _, k := range strings.Split(packs, ",") {
		if k = strings.TrimSpace(k); k != "" && !have[k] {
			bad = append(bad, k)
		}
	}
	return bad
}

// Catalog lists the plan's services as the result table shows them.
func Catalog(p *plan.Plan) []check.Service {
	out := make([]check.Service, 0, len(p.Services))
	for _, s := range p.Services {
		out = append(out, check.Service{ID: s.ID, Title: s.Title, Category: check.Category(s.Category), Homepage: s.Homepage, Pack: s.Pack})
	}
	return out
}

// Select keeps the services named in only (comma separated) and reports unknown ids. With only empty it keeps
// every service outside a pack, plus those of the packs named in packs (comma separated).
func Select(p *plan.Plan, only, packs string) (*plan.Plan, []string) {
	if strings.TrimSpace(only) == "" {
		want := map[string]bool{}
		for _, k := range strings.Split(packs, ",") {
			want[strings.TrimSpace(k)] = true
		}
		q := *p
		q.Services = nil
		for _, s := range p.Services {
			if s.Pack == "" || want[s.Pack] {
				q.Services = append(q.Services, s)
			}
		}
		return &q, nil
	}
	want := map[string]bool{}
	for _, id := range strings.Split(only, ",") {
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
			want[p.Canonical(id)] = true
		}
	}
	q := *p
	q.Services = nil
	for _, s := range p.Services {
		if want[s.ID] {
			q.Services = append(q.Services, s)
			delete(want, s.ID)
		}
	}
	var missing []string
	for id := range want {
		missing = append(missing, id)
	}
	sort.Strings(missing)
	return &q, missing
}

// Unknown gives every service of the plan the status unknown with detail (no connectivity, for example).
func Unknown(p *plan.Plan, detail string) []check.Result {
	out := make([]check.Result, 0, len(p.Services))
	for _, s := range p.Services {
		out = append(out, check.Result{ID: s.ID, Status: check.Unknown, Detail: detail, Confidence: check.Signal})
	}
	return out
}

// Classify sends a run's observations for the address ip and returns the statuses, in plan order. classify must
// go over the same address family as the run (the service checks the source address).
func Classify(ctx context.Context, a *api.Client, ip report.IP, obs []plan.ServiceObs) ([]check.Result, error) {
	if ip.Address == "" {
		return nil, errors.New("own IP address unknown, so the run cannot be classified")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return a.Classify(cctx, api.ClassifyRequest{IP: ip.Address, Country: ip.Country, Services: obs})
}
