// Package agent runs the checks on a schedule and posts each run to the
// cloud ingest endpoint (paid monitoring, DESIGN.md section 1).
//
// Schedule: a random start delay (up to StartJitter), then one run every
// Every plus a random 0..Jitter (never earlier, so the cloud's minimum
// interval per plan is respected). A failed run (no address, network error,
// 5xx) is retried with exponential backoff (30 s, 1 m, 2 m ... capped at 15 m)
// until it succeeds or the next scheduled run is due. 401 (bad token) stops the
// agent with ErrBadToken; 429 waits for Retry-After; other 4xx are logged and
// the agent waits for the next run.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/report"
)

// ErrBadToken means the cloud rejected the agent token: retrying cannot help.
var ErrBadToken = errors.New("the agent token was rejected (401); rotate it on the dashboard and reinstall")

// ErrRemoved means the remote config says this exit was removed in the cabinet.
var ErrRemoved = errors.New("this exit was removed in the cabinet")

// ErrUpdate means a newer release is staged and the agent stops so the installer's hook can install it.
var ErrUpdate = errors.New("a newer release is staged; restarting to install it")

// Remote is the cabinet's remote config, consulted before each run and while waiting for the next one.
type Remote interface {
	// Poll fetches the config (and runs test requests); beforeRun marks the poll made before a run.
	Poll(ctx context.Context, beforeRun bool)
	State() RemoteState
}

// RemoteState is what the loop needs from the remote config, after local flags have had their say.
type RemoteState struct {
	Paused, Remove bool
	// Update means a verified release is staged for the installer's hook: the agent exits so it can be installed.
	Update bool
	// Every replaces Config.Every when set (already within MinEvery..MaxEvery).
	Every time.Duration
	// PollEvery is the wait between polls; 0 = no polls between runs.
	PollEvery time.Duration
}

// Limits for Every.
const (
	MinEvery = 5 * time.Minute
	MaxEvery = 24 * time.Hour
)

// Backoff bounds.
const (
	BackoffBase = 30 * time.Second
	BackoffMax  = 15 * time.Minute
)

// Config wires the agent. Collect and Post are required.
type Config struct {
	Every time.Duration
	// Jitter is the most a run is delayed past Every (default min(Every/10, 5m)).
	Jitter time.Duration
	// StartJitter is the most the first run is delayed (default min(Every, 60s)).
	StartJitter time.Duration
	// Once makes one run (with retries) and returns.
	Once bool
	// Remote, when set, can pause, re-time or remove the agent.
	Remote Remote

	// Collect runs the checks and returns the document to post.
	Collect func(ctx context.Context) (report.Document, error)
	// Post sends a document to the cloud.
	Post func(ctx context.Context, doc report.Document) (api.IngestResponse, error)

	Log   *slog.Logger
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
	Rand  func() float64 // in [0,1)
}

func (c *Config) defaults() error {
	if c.Collect == nil || c.Post == nil {
		return errors.New("agent: Collect and Post are required")
	}
	if c.Every < MinEvery || c.Every > MaxEvery {
		return fmt.Errorf("--every must be between %s and %s", MinEvery, MaxEvery)
	}
	if c.Jitter <= 0 {
		c.Jitter = min(c.Every/10, 5*time.Minute)
	}
	if c.StartJitter <= 0 {
		c.StartJitter = min(c.Every, time.Minute)
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	if c.Rand == nil {
		c.Rand = rand.Float64
	}
	return nil
}

// Validate reports a configuration error without running.
func Validate(every time.Duration) error {
	c := Config{Every: every, Collect: func(context.Context) (report.Document, error) { return report.Document{}, nil },
		Post: func(context.Context, report.Document) (api.IngestResponse, error) { return api.IngestResponse{}, nil }}
	return c.defaults()
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Backoff returns the wait before retry number n (1-based).
func Backoff(n int) time.Duration {
	d := BackoffBase
	for i := 1; i < n && d < BackoffMax; i++ {
		d *= 2
	}
	return min(d, BackoffMax)
}

// Run loops until ctx is cancelled (returns nil), the token is rejected (returns ErrBadToken), the exit is removed
// in the cabinet (returns ErrRemoved), or, with Once, after one run (returns its error).
func Run(ctx context.Context, c Config) error {
	if err := c.defaults(); err != nil {
		return err
	}
	c.Log.Info("agent started", "every", c.Every.String(), "jitter", c.Jitter.String(), "once", c.Once)
	if !c.Once {
		d := time.Duration(c.Rand() * float64(c.StartJitter))
		c.Log.Info("first run scheduled", "in", d.Round(time.Second).String())
		if c.Sleep(ctx, d) != nil {
			return stopped(c)
		}
	}
	paused := false
	for {
		runStart := c.Now()
		st := c.remote(ctx, true)
		if st.Remove {
			c.Log.Warn("stopping", "reason", ErrRemoved.Error())
			return ErrRemoved
		}
		if st.Update && !c.Once {
			c.Log.Info("stopping", "reason", ErrUpdate.Error())
			return ErrUpdate
		}
		if st.Paused != paused {
			paused = st.Paused
			if paused {
				c.Log.Warn("paused in the cabinet: no checks run until it is resumed")
			} else {
				c.Log.Info("resumed in the cabinet")
			}
		}
		every := c.every(st)
		next := runStart.Add(every + time.Duration(c.Rand()*float64(c.Jitter)))
		var err error
		if !paused {
			err = c.cycle(ctx, &next)
		}
		if errors.Is(err, ErrBadToken) {
			c.Log.Error("stopping", "reason", err.Error())
			return err
		}
		if ctx.Err() != nil {
			return stopped(c)
		}
		if c.Once {
			return err
		}
		c.Log.Info("next run scheduled", "in", next.Sub(c.Now()).Round(time.Second).String())
		if err := c.wait(ctx, runStart, every, &next, paused); err != nil {
			if errors.Is(err, ErrRemoved) || errors.Is(err, ErrUpdate) {
				c.Log.Warn("stopping", "reason", err.Error())
				return err
			}
			return stopped(c)
		}
	}
}

func (c Config) remote(ctx context.Context, beforeRun bool) RemoteState {
	if c.Remote == nil {
		return RemoteState{}
	}
	c.Remote.Poll(ctx, beforeRun)
	return c.Remote.State()
}

func (c Config) every(st RemoteState) time.Duration {
	if st.Every >= MinEvery && st.Every <= MaxEvery {
		return st.Every
	}
	return c.Every
}

// wait sleeps until *next, polling the remote config on the way: a resume or pause ends the wait early, a new
// interval moves *next, a removal ends it with ErrRemoved.
func (c Config) wait(ctx context.Context, runStart time.Time, every time.Duration, next *time.Time, paused bool) error {
	for {
		d := next.Sub(c.Now())
		if d <= 0 {
			return nil
		}
		if c.Remote != nil {
			if pe := c.Remote.State().PollEvery; pe > 0 && pe < d {
				d = pe
			}
		}
		if err := c.Sleep(ctx, d); err != nil {
			return err
		}
		if c.Remote == nil || !c.Now().Before(*next) {
			continue
		}
		st := c.remote(ctx, false)
		switch {
		case st.Remove:
			return ErrRemoved
		case st.Update:
			return ErrUpdate
		case st.Paused != paused:
			return nil // the loop logs the change and runs (or skips) right away
		}
		if e := c.every(st); e != every {
			every = e
			n := runStart.Add(e)
			if n.Before(c.Now()) {
				n = c.Now()
			}
			*next = n
			c.Log.Info("interval changed in the cabinet", "every", e.String(), "next in", n.Sub(c.Now()).Round(time.Second).String())
		}
	}
}

func stopped(c Config) error {
	c.Log.Info("agent stopped")
	return nil
}

// cycle makes one run with retries; it may push *next later (Retry-After).
func (c Config) cycle(ctx context.Context, next *time.Time) error {
	var (
		doc  report.Document
		have bool
		last error
	)
	for attempt := 1; ; attempt++ {
		if !have {
			start := c.Now()
			d, err := c.Collect(ctx)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				last = err
				c.Log.Warn("run failed", "attempt", attempt, "err", err.Error())
			} else {
				doc, have = d, true
				c.Log.Info("run done", append([]any{"took", c.Now().Sub(start).Round(time.Millisecond).String()}, summary(doc)...)...)
			}
		}
		if have {
			r, err := c.Post(ctx, doc)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err == nil {
				c.Log.Info("posted", "services", r.Services, "changes", r.Changes)
				return nil
			}
			last = err
			var ae *api.Error
			if errors.As(err, &ae) {
				switch {
				case ae.Status == 401:
					return ErrBadToken
				case ae.Status == 409:
					// duplicate_run: this run was already accepted (an earlier answer was lost)
					c.Log.Info("already accepted", "code", ae.Code)
					return nil
				case ae.Status == 429:
					// Retry the same run once the server allows it, if that is before the next run is due;
					// otherwise skip it and start the next run no earlier than allowed.
					if ae.RetryAfter > 0 && c.Now().Add(ae.RetryAfter).Before(*next) {
						c.Log.Warn("post refused, retrying this run later", "status", ae.Status, "code", ae.Code, "retryAfter", ae.RetryAfter.String())
						if c.Sleep(ctx, ae.RetryAfter) != nil {
							return ctx.Err()
						}
						continue
					}
					if ae.RetryAfter > 0 {
						if t := c.Now().Add(ae.RetryAfter); t.After(*next) {
							*next = t
						}
					}
					c.Log.Warn("post refused, waiting", "status", ae.Status, "code", ae.Code, "retryAfter", ae.RetryAfter.String(), "msg", ae.Message)
					return err
				case ae.Status >= 400 && ae.Status < 500:
					c.Log.Error("post refused", "status", ae.Status, "code", ae.Code, "msg", ae.Message)
					return err
				}
			}
			c.Log.Warn("post failed", "attempt", attempt, "err", err.Error())
		}
		wait := Backoff(attempt)
		if c.Now().Add(wait).After(*next) {
			c.Log.Warn("giving up on this run, next run is due first", "err", last.Error())
			return last
		}
		c.Log.Info("retrying", "in", wait.String())
		if c.Sleep(ctx, wait) != nil {
			return ctx.Err()
		}
	}
}

// summary turns a document into log attributes: counts per shown status.
func summary(doc report.Document) []any {
	counts := map[string]int{}
	for _, r := range doc.Results {
		k := string(r.Status)
		if r.IsChallenge() {
			k = "challenge"
		}
		counts[k]++
	}
	out := []any{"services", len(doc.Results)}
	for _, k := range []string{"ok", "partial", "region", "flagged", "challenge", "failed", "unknown"} {
		if counts[k] > 0 {
			out = append(out, k, counts[k])
		}
	}
	if doc.IP.ASN != 0 {
		out = append(out, "asn", doc.IP.ASN)
	}
	if doc.IP.Country != "" {
		out = append(out, "country", doc.IP.Country)
	}
	return out
}
