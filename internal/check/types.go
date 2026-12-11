// Package check is the framework: statuses, the Check interface, the HTTP
// client used by every check and the concurrent runner.
package check

import "context"

// Status is the outcome of one check (DESIGN.md section 3).
type Status string

const (
	OK      Status = "ok"
	Partial Status = "partial"
	Region  Status = "region"
	Flagged Status = "flagged"
	Failed  Status = "failed"
	Unknown Status = "unknown"
)

// Confidence says how strong the evidence behind a verdict is (schema 2).
type Confidence string

const (
	// Confirmed: the service answered explicitly about this address (an API
	// field, an explicit block or "not in your country" page, a redirect to its
	// own unavailable page).
	Confirmed Confidence = "confirmed"
	// Signal: the verdict is inferred (a challenge or captcha a real browser may
	// pass, missing catalogue titles, missing offer text). failed and unknown
	// results always carry Signal: they confirm nothing.
	Signal Confidence = "signal"
)

// Category groups services in the table and in catalog.json.
type Category string

const (
	Streaming Category = "streaming"
	Music     Category = "music"
	AI        Category = "ai"
	Social    Category = "social"
	Gaming    Category = "gaming"
	Shopping  Category = "shopping"
	Dev       Category = "dev"
	Other     Category = "other"
)

// Categories lists categories in display order.
var Categories = []Category{Streaming, Music, AI, Social, Gaming, Shopping, Dev, Other}

// Service is one catalogue entry (mirrored to catalog.json).
type Service struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Category Category `json:"category"`
	Homepage string   `json:"homepage"`
	// Pack is the opt-in group the service belongs to ("" for the default set).
	Pack string `json:"pack,omitempty"`
}

// Result is one element of the "results" array of the result document (schema 2).
type Result struct {
	ID     string `json:"id"`
	Status Status `json:"status"`
	Region string `json:"region"`
	Detail string `json:"detail"`
	// Confidence is filled in by the runner when a check leaves it empty:
	// Confirmed for ok/partial/region/flagged, Signal for failed/unknown.
	Confidence Confidence `json:"confidence"`
	LatencyMs  int64      `json:"latencyMs"`
}

// ValidStatus reports whether s is one of the six statuses.
func ValidStatus(s Status) bool {
	switch s {
	case OK, Partial, Region, Flagged, Failed, Unknown:
		return true
	}
	return false
}

// AsSignal returns r marked as inferred rather than confirmed.
func (r Result) AsSignal() Result { r.Confidence = Signal; return r }

// IsChallenge reports a flagged verdict that rests only on a challenge or
// captcha wall: shown as "challenge", not as a confirmed block.
func (r Result) IsChallenge() bool { return r.Status == Flagged && r.Confidence == Signal }

// Check inspects one service from the machine it runs on.
type Check interface {
	Service() Service
	// Run must be cheap (a few small requests) and must return a Result even
	// on errors. ID and latency are filled in by the runner.
	Run(ctx context.Context, c *Client) Result
}

type funcCheck struct {
	svc Service
	fn  func(ctx context.Context, c *Client) Result
}

func (f funcCheck) Service() Service                          { return f.svc }
func (f funcCheck) Run(ctx context.Context, c *Client) Result { return f.fn(ctx, c) }

// Func builds a Check from a function.
func Func(svc Service, fn func(ctx context.Context, c *Client) Result) Check {
	return funcCheck{svc: svc, fn: fn}
}

// Result constructors. detail is clipped to 80 runes by the runner.

func Res(s Status, region, detail string) Result {
	return Result{Status: s, Region: region, Detail: detail}
}
func OKRes(region, detail string) Result      { return Res(OK, region, detail) }
func PartialRes(region, detail string) Result { return Res(Partial, region, detail) }
func RegionRes(region, detail string) Result  { return Res(Region, region, detail) }
func FlaggedRes(region, detail string) Result { return Res(Flagged, region, detail) }
func FailedRes(detail string) Result          { return Res(Failed, "", detail) }
func UnknownRes(detail string) Result         { return Res(Unknown, "", detail) }
