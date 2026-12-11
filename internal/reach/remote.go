package reach

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"exitdial.com/checker/internal/plan"
)

// The signed target list (agent --reach-v2): the cloud rebuilds the list from the RIPE Atlas anchors API once a
// week and signs it with the plan key (GET /api/v1/reach/targets). The agent keeps the last good copy in its state
// directory and falls back to the list compiled into this binary, so a missing or bad list never stops a run.

// TargetsKind is the "kind" of the signed target list; a plan or any other signed document is refused.
const TargetsKind = "reach-targets"

// TargetList is the signed payload.
type TargetList struct {
	Kind      string   `json:"kind"`
	V         int      `json:"v"`
	Generated int64    `json:"generated"` // when the cloud built the list from the anchors API
	Expires   int64    `json:"expires"`
	Targets   []Target `json:"targets"`
}

const (
	// MinListTargets refuses a list that lost most of its targets (an API outage upstream, not a real change).
	MinListTargets = 100
	// MaxListTargets bounds the list (about 3 per country).
	MaxListTargets = 1000
	// RefreshEvery is how often the agent asks the cloud for a new list.
	RefreshEvery = 7 * 24 * time.Hour
	// TargetsCacheFile is the last good signed list in the state directory.
	TargetsCacheFile = "reach-targets.json"
)

// OpenTargetList verifies a signed list and validates every target in it. One bad target refuses the whole list:
// the list is ours and signed, so a bad entry means a bug, and the embedded list is the safer choice.
func OpenTargetList(b []byte, now time.Time) (*TargetList, error) {
	payload, err := plan.OpenPayload(b, TargetsKind)
	if err != nil {
		return nil, err
	}
	var l TargetList
	if err := json.Unmarshal(payload, &l); err != nil {
		return nil, fmt.Errorf("reach targets: %w", err)
	}
	if l.V != 1 {
		return nil, fmt.Errorf("reach targets: version %d is not supported", l.V)
	}
	if now.Add(plan.Skew).Unix() < l.Generated || now.Add(-plan.Skew).Unix() > l.Expires {
		return nil, errors.New("reach targets: expired or not yet valid (check this machine's clock)")
	}
	if len(l.Targets) < MinListTargets || len(l.Targets) > MaxListTargets {
		return nil, fmt.Errorf("reach targets: %d targets, expected %d-%d", len(l.Targets), MinListTargets, MaxListTargets)
	}
	for _, t := range l.Targets {
		if why := t.Valid(); why != "" {
			return nil, fmt.Errorf("reach target %s (%s): %s", t.Host, t.CC, why)
		}
	}
	sort.SliceStable(l.Targets, func(i, j int) bool { return l.Targets[i].CC < l.Targets[j].CC })
	return &l, nil
}

// TargetSource picks the list a run uses: a fresh signed list from the cloud when the cached one is older than
// RefreshEvery, else the cached one, else the embedded one.
type TargetSource struct {
	Fetch func(ctx context.Context) ([]byte, error) // GET /api/v1/reach/targets; nil = never fetch
	Dir   string                                    // state directory; "" = no cache
	Now   func() time.Time
}

// Load returns the targets and where they came from ("cloud", "cache" or "embedded"). err is the reason the
// cloud list was not used, for the log; the targets are always usable when the embedded list is.
func (s TargetSource) Load(ctx context.Context) ([]Target, string, error) {
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	cache := ""
	if s.Dir != "" {
		cache = filepath.Join(s.Dir, TargetsCacheFile)
	}
	var cached *TargetList
	stale := true
	if cache != "" {
		if b, err := os.ReadFile(cache); err == nil {
			if l, err := OpenTargetList(b, now); err == nil {
				cached = l
				if st, err := os.Stat(cache); err == nil && now.Sub(st.ModTime()) < RefreshEvery {
					stale = false
				}
			}
		}
	}
	var why error
	if stale && s.Fetch != nil {
		b, err := s.Fetch(ctx)
		if err == nil {
			var l *TargetList
			if l, err = OpenTargetList(b, now); err == nil {
				if cache != "" {
					_ = os.MkdirAll(s.Dir, 0o700)
					_ = os.WriteFile(cache, b, 0o600)
				}
				return l.Targets, "cloud", nil
			}
		}
		why = err
	}
	if cached != nil {
		return cached.Targets, "cache", why
	}
	all, err := Targets()
	if err != nil {
		return nil, "", err
	}
	return all, "embedded", why
}
