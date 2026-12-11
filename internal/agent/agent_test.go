package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

// fake is a virtual clock: Sleep advances time and records the wait; after
// maxSleeps sleeps it cancels the context (the "SIGTERM" of the test).
type fake struct {
	now       time.Time
	waits     []time.Duration
	maxSleeps int
	cancel    context.CancelFunc
	collects  int
	posts     int
	postErrs  []error // returned in order, then nil
	collErrs  []error
	logs      bytes.Buffer
}

func newFake(maxSleeps int) (*fake, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	return &fake{now: time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), maxSleeps: maxSleeps, cancel: cancel}, ctx
}

func (f *fake) config(every time.Duration) Config {
	return Config{
		Every: every,
		Collect: func(context.Context) (report.Document, error) {
			f.collects++
			f.now = f.now.Add(5 * time.Second)
			if len(f.collErrs) > 0 {
				e := f.collErrs[0]
				f.collErrs = f.collErrs[1:]
				return report.Document{}, e
			}
			return report.Document{Schema: report.Schema, IP: report.IP{ASN: 31898, Country: "DE"}, Results: []check.Result{
				{ID: "netflix", Status: check.Partial, Confidence: check.Signal},
				{ID: "perplexity", Status: check.Flagged, Confidence: check.Signal},
				{ID: "reddit", Status: check.Flagged, Confidence: check.Confirmed},
			}}, nil
		},
		Post: func(context.Context, report.Document) (api.IngestResponse, error) {
			f.posts++
			if len(f.postErrs) > 0 {
				e := f.postErrs[0]
				f.postErrs = f.postErrs[1:]
				return api.IngestResponse{}, e
			}
			return api.IngestResponse{Accepted: true, Services: 3}, nil
		},
		Log:  slog.New(slog.NewTextHandler(&f.logs, nil)),
		Now:  func() time.Time { return f.now },
		Rand: func() float64 { return 0.5 },
		Sleep: func(ctx context.Context, d time.Duration) error {
			f.waits = append(f.waits, d)
			f.now = f.now.Add(d)
			if len(f.waits) >= f.maxSleeps {
				f.cancel()
				return context.Canceled
			}
			return nil
		},
	}
}

func TestScheduleWithJitter(t *testing.T) {
	f, ctx := newFake(3)
	if err := Run(ctx, f.config(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// start jitter 0.5*60s, then every + 0.5*5m minus the 5 s the run took
	want := []time.Duration{30 * time.Second, time.Hour + 150*time.Second - 5*time.Second, time.Hour + 150*time.Second - 5*time.Second}
	if len(f.waits) != 3 || f.waits[0] != want[0] || f.waits[1] != want[1] || f.waits[2] != want[2] {
		t.Fatalf("waits %v, want %v", f.waits, want)
	}
	if f.collects != 2 || f.posts != 2 {
		t.Errorf("collects %d posts %d", f.collects, f.posts)
	}
	logs := f.logs.String()
	for _, s := range []string{"agent started", "run done", "partial=1", "flagged=1", "challenge=1", "asn=31898", "posted", "agent stopped"} {
		if !strings.Contains(logs, s) {
			t.Errorf("log lacks %q:\n%s", s, logs)
		}
	}
}

func TestJitterNeverEarly(t *testing.T) {
	f, ctx := newFake(2)
	c := f.config(time.Hour)
	c.Rand = func() float64 { return 0 }
	_ = Run(ctx, c)
	if f.waits[1] < time.Hour-5*time.Second {
		t.Fatalf("ran early: %v", f.waits)
	}
}

func TestBackoffOnServerErrors(t *testing.T) {
	f, ctx := newFake(10)
	f.postErrs = []error{&api.Error{Status: 502}, errors.New("dial tcp: i/o timeout")}
	c := f.config(time.Hour)
	c.Once = true
	if err := Run(ctx, c); err != nil {
		t.Fatal(err)
	}
	if f.collects != 1 || f.posts != 3 {
		t.Fatalf("collects %d posts %d", f.collects, f.posts)
	}
	if len(f.waits) != 2 || f.waits[0] != 30*time.Second || f.waits[1] != time.Minute {
		t.Fatalf("backoff waits %v", f.waits)
	}
}

func TestGiveUpWhenNextRunIsDue(t *testing.T) {
	f, ctx := newFake(100)
	for i := 0; i < 20; i++ {
		f.collErrs = append(f.collErrs, errors.New("no address: whoami and trace failed"))
	}
	c := f.config(5 * time.Minute)
	c.Once = true
	err := Run(ctx, c)
	if err == nil || !strings.Contains(err.Error(), "no address") {
		t.Fatalf("err %v", err)
	}
	// next is due 5m + 15s after start: retries at 30s, 1m, 2m fit, 4m does not.
	if f.collects != 4 || f.posts != 0 {
		t.Fatalf("collects %d posts %d waits %v", f.collects, f.posts, f.waits)
	}
	if !strings.Contains(f.logs.String(), "giving up on this run") {
		t.Error("no give-up log")
	}
}

func TestBadTokenStops(t *testing.T) {
	f, ctx := newFake(100)
	f.postErrs = []error{&api.Error{Status: 401, Code: "unauthorized"}}
	if err := Run(ctx, f.config(time.Hour)); !errors.Is(err, ErrBadToken) {
		t.Fatalf("err %v", err)
	}
	if f.posts != 1 {
		t.Errorf("posts %d", f.posts)
	}
}

func TestTooSoonWaitsForRetryAfter(t *testing.T) {
	f, ctx := newFake(3)
	f.postErrs = []error{&api.Error{Status: 429, Code: "too_soon", RetryAfter: 2 * time.Hour}}
	_ = Run(ctx, f.config(time.Hour))
	// waits: start jitter, then Retry-After (from the moment of the answer), no retry in between
	if f.posts != 2 || f.waits[1] != 2*time.Hour {
		t.Fatalf("posts %d waits %v", f.posts, f.waits)
	}
}

func TestOtherClientErrorsAreNotRetried(t *testing.T) {
	f, ctx := newFake(100)
	f.postErrs = []error{&api.Error{Status: 403, Code: "ip_mismatch"}}
	c := f.config(time.Hour)
	c.Once = true
	if err := Run(ctx, c); err == nil || f.posts != 1 || len(f.waits) != 0 {
		t.Fatalf("err %v posts %d waits %v", err, f.posts, f.waits)
	}
}

func TestBackoffAndValidate(t *testing.T) {
	for n, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute, 5: 8 * time.Minute, 6: 15 * time.Minute, 40: 15 * time.Minute} {
		if got := Backoff(n); got != want {
			t.Errorf("Backoff(%d) = %v, want %v", n, got, want)
		}
	}
	for d, ok := range map[time.Duration]bool{time.Minute: false, 5 * time.Minute: true, time.Hour: true, 25 * time.Hour: false} {
		if (Validate(d) == nil) != ok {
			t.Errorf("Validate(%v) ok=%v", d, !ok)
		}
	}
}

func TestRealSleepStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleep(ctx, time.Hour); err == nil {
		t.Fatal("sleep ignored cancel")
	}
}

func TestShortRetryAfterRetriesTheSameRun(t *testing.T) {
	f, ctx := newFake(100)
	f.postErrs = []error{&api.Error{Status: 429, Code: "too_soon", RetryAfter: 90 * time.Second}}
	c := f.config(time.Hour)
	c.Once = true
	if err := Run(ctx, c); err != nil {
		t.Fatal(err)
	}
	if f.collects != 1 || f.posts != 2 || f.waits[len(f.waits)-1] != 90*time.Second {
		t.Fatalf("collects %d posts %d waits %v", f.collects, f.posts, f.waits)
	}
}

func TestDuplicateRunCountsAsDelivered(t *testing.T) {
	f, ctx := newFake(100)
	f.postErrs = []error{&api.Error{Status: 409, Code: "duplicate_run"}}
	c := f.config(time.Hour)
	c.Once = true
	if err := Run(ctx, c); err != nil || f.posts != 1 {
		t.Fatalf("err %v posts %d", err, f.posts)
	}
}

// fakeRemote returns states from a script, one per poll (the last repeats).
type fakeRemote struct {
	states []RemoteState
	polls  []bool // beforeRun of each poll
}

func (r *fakeRemote) Poll(_ context.Context, beforeRun bool) { r.polls = append(r.polls, beforeRun) }

func (r *fakeRemote) State() RemoteState {
	i := min(len(r.polls), len(r.states)) - 1
	if i < 0 {
		i = 0
	}
	return r.states[i]
}

func TestRemotePauseResume(t *testing.T) {
	f, ctx := newFake(12)
	c := f.config(time.Hour)
	poll := 5 * time.Minute
	// run, then paused for two polls, then resumed: the run comes at once, not at the next hour
	c.Remote = &fakeRemote{states: []RemoteState{{PollEvery: poll}, {PollEvery: poll}, {Paused: true, PollEvery: poll}, {Paused: true, PollEvery: poll}, {PollEvery: poll}}}
	if err := Run(ctx, c); err != nil {
		t.Fatal(err)
	}
	if f.collects < 2 || f.posts < 2 {
		t.Fatalf("collects %d posts %d\n%s", f.collects, f.posts, f.logs.String())
	}
	logs := f.logs.String()
	if !strings.Contains(logs, "paused in the cabinet") || !strings.Contains(logs, "resumed in the cabinet") {
		t.Fatal(logs)
	}
	// while waiting, no sleep is longer than the poll interval
	for _, w := range f.waits[1:] {
		if w > poll {
			t.Fatalf("slept %s past the poll interval", w)
		}
	}
}

func TestRemotePausedRunsNothing(t *testing.T) {
	f, ctx := newFake(10)
	c := f.config(time.Hour)
	c.Remote = &fakeRemote{states: []RemoteState{{Paused: true, PollEvery: time.Minute}}}
	Run(ctx, c)
	if f.collects != 0 || f.posts != 0 {
		t.Fatalf("paused agent ran: %d %d", f.collects, f.posts)
	}
}

func TestRemoteRemove(t *testing.T) {
	f, ctx := newFake(20)
	c := f.config(time.Hour)
	r := &fakeRemote{states: []RemoteState{{PollEvery: time.Minute}, {PollEvery: time.Minute}, {PollEvery: time.Minute}, {Remove: true}}}
	c.Remote = r
	if err := Run(ctx, c); !errors.Is(err, ErrRemoved) {
		t.Fatalf("err %v", err)
	}
	if f.collects != 1 {
		t.Fatalf("collects %d", f.collects)
	}
	// removal at the poll before a run
	f2, ctx2 := newFake(20)
	c2 := f2.config(time.Hour)
	c2.Once = true
	c2.Remote = &fakeRemote{states: []RemoteState{{Remove: true}}}
	if err := Run(ctx2, c2); !errors.Is(err, ErrRemoved) || f2.collects != 0 {
		t.Fatalf("err %v collects %d", err, f2.collects)
	}
}

func TestRemoteInterval(t *testing.T) {
	f, ctx := newFake(40)
	c := f.config(time.Hour)
	// the cabinet sets 15 minutes from the second poll on
	c.Remote = &fakeRemote{states: []RemoteState{{PollEvery: time.Minute}, {Every: 15 * time.Minute, PollEvery: time.Minute}}}
	start := f.now
	Run(ctx, c)
	if f.collects < 2 {
		t.Fatalf("collects %d", f.collects)
	}
	if took := f.now.Sub(start); took > 50*time.Minute {
		t.Fatalf("second run not moved earlier: %s", took)
	}
	if !strings.Contains(f.logs.String(), "interval changed in the cabinet") {
		t.Fatal(f.logs.String())
	}
	// an out-of-range interval is ignored
	if got := (Config{Every: time.Hour}).every(RemoteState{Every: time.Second}); got != time.Hour {
		t.Fatal(got)
	}
}

func TestRemoteUpdateStops(t *testing.T) {
	f, ctx := newFake(20)
	c := f.config(time.Hour)
	c.Remote = &fakeRemote{states: []RemoteState{{PollEvery: time.Minute}, {PollEvery: time.Minute}, {Update: true}}}
	if err := Run(ctx, c); !errors.Is(err, ErrUpdate) || f.collects != 1 {
		t.Fatalf("err %v collects %d", err, f.collects)
	}
	// --once never stops for an update
	f2, ctx2 := newFake(20)
	c2 := f2.config(time.Hour)
	c2.Once = true
	c2.Remote = &fakeRemote{states: []RemoteState{{Update: true}}}
	if err := Run(ctx2, c2); err != nil || f2.collects != 1 {
		t.Fatalf("once: err %v collects %d", err, f2.collects)
	}
}
