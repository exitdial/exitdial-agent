package remote

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
)

// ConfigFile is where the last good config is kept, in the agent's state directory (root-only under systemd).
const ConfigFile = "remote-config.json"

// Store keeps the last good answer (body, signature, ETag) so it can be re-verified at start.
type Store struct{ Dir string }

func (s Store) path() string { return filepath.Join(s.Dir, ConfigFile) }

// Load returns the stored answer, if any.
func (s Store) Load() (Response, bool) {
	if s.Dir == "" {
		return Response{}, false
	}
	b, err := os.ReadFile(s.path())
	if err != nil || len(b) > 2*MaxBody {
		return Response{}, false
	}
	var r Response
	if json.Unmarshal(b, &r) != nil || len(r.Body) == 0 {
		return Response{}, false
	}
	return r, true
}

// Save writes the answer atomically, readable by this user only.
func (s Store) Save(r Response) error {
	if s.Dir == "" {
		return nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".remote-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path())
}

// BindingFile keeps an enrolled agent's exit binding (§5.1), next to the stored config.
const BindingFile = "exit-binding.json"

type binding struct {
	For  string `json:"for"`
	Exit int64  `json:"exit"`
}

// LoadBinding returns the exit bound to the credential with fingerprint fp (0: none). A binding of another
// credential (the agent enrolled again) does not count.
func (s Store) LoadBinding(fp string) int64 {
	if s.Dir == "" {
		return 0
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, BindingFile))
	var v binding
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &v) != nil || v.For != fp || v.Exit <= 0 {
		return 0
	}
	return v.Exit
}

// SaveBinding binds the credential with fingerprint fp to exit id.
func (s Store) SaveBinding(fp string, id int64) error {
	if s.Dir == "" {
		return nil
	}
	b, _ := json.Marshal(binding{For: fp, Exit: id})
	tmp := filepath.Join(s.Dir, "."+BindingFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.Dir, BindingFile))
}

// Clear removes the stored config.
func (s Store) Clear() {
	if s.Dir != "" {
		os.Remove(s.path())
	}
}

// Fetcher talks to the API: the config (with If-None-Match) and test results.
type Fetcher interface {
	// Config returns the HTTP status (200, 304, ...) and, for 200, the answer. err is a network error.
	Config(ctx context.Context, etag string) (int, Response, error)
	// TestResult posts one test result and returns the HTTP status. err is a network error.
	TestResult(ctx context.Context, id string, r check.Result) (int, error)
}

// Controller polls the config, keeps the last good one and runs test requests. It is not safe for concurrent use.
type Controller struct {
	Fetch Fetcher
	Store Store
	Opts  Options
	// RunTest runs one test check with the agent's current settings.
	RunTest func(ctx context.Context, d engine.Def) check.Result
	Log     *slog.Logger
	Now     func() time.Time

	applied  *Config
	etag     string
	offset   time.Duration // the server's clock minus this machine's, from the last Date seen
	skewWarn time.Time     // when a clock difference was last logged
	bound    int64         // the exit an enrolled agent is bound to (0: none yet, or a monitor token)
	lastPoll time.Time
	refused  bool // 401: one attempt per run only
	done     map[string]bool
	pending  map[string]check.Result // run, not yet posted (network error)
	logged   map[string]bool
}

func (c *Controller) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Controller) log() *slog.Logger {
	if c.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return c.Log
}

// once logs a message the first time it is seen (until Reset by a good config).
func (c *Controller) once(level slog.Level, msg string, args ...any) {
	if c.logged == nil {
		c.logged = map[string]bool{}
	}
	if c.logged[msg] {
		return
	}
	c.logged[msg] = true
	c.log().Log(context.Background(), level, msg, args...)
}

// Start re-verifies the stored config (its signature, and that it is for this credential).
func (c *Controller) Start() {
	r, ok := c.Store.Load()
	if !ok {
		return
	}
	o := c.Opts
	o.MinVersion = 0
	if Enrolled(o.Credential) {
		c.bound = c.Store.LoadBinding(Fingerprint(o.Credential))
		o.BoundExit = c.bound
	}
	cfg, err := Open(r, o)
	if err != nil {
		c.log().Warn("stored remote config not used", "err", err.Error())
		c.Store.Clear()
		return
	}
	c.applied, c.etag = cfg, r.ETag
	c.log().Info("remote config loaded", "version", cfg.Version)
}

// Applied is the config in force, or nil.
func (c *Controller) Applied() *Config { return c.applied }

// serverNow is the server's time as last seen: this machine's clock corrected by the last Date.
func (c *Controller) serverNow() time.Time { return c.now().Add(c.offset) }

// Stale reports an applied body issued more than StaleAfter ago (by the server's clock): its remote custom checks
// and test requests no longer run until a fresh body arrives. A body without issued_at is never stale.
func (c *Controller) Stale() bool {
	return c.applied != nil && c.applied.IssuedAt != 0 && c.serverNow().Unix()-c.applied.IssuedAt > int64(StaleAfter/time.Second)
}

// RemoteChecks are the cabinet's custom checks to run, none while the applied body is stale.
func (c *Controller) RemoteChecks() []engine.Def {
	if c.applied == nil {
		return nil
	}
	if c.Stale() {
		c.once(slog.LevelWarn, "remote custom checks and test requests paused: the last config from the server is over 24 h old")
		return nil
	}
	return c.applied.CustomDefs
}

// sawDate records the server's clock from a response and warns, at most once a day, when this machine's differs.
func (c *Controller) sawDate(date int64) {
	if date <= 0 {
		return
	}
	now := c.now()
	c.offset = time.Unix(date, 0).Sub(now)
	if (c.offset > ClockWarnAfter || c.offset < -ClockWarnAfter) && (c.skewWarn.IsZero() || now.Sub(c.skewWarn) >= 24*time.Hour) {
		c.skewWarn = now
		c.log().Warn("this machine's clock differs from the server's; config freshness is judged by the server's time",
			"server_minus_local", c.offset.Round(time.Second).String())
	}
}

// PollEvery is the wait between polls: the config's poll_sec, 300 s when none is applied, and nothing (0) after a
// 401 (then only the poll before each run is made).
func (c *Controller) PollEvery() time.Duration {
	if c.refused {
		return 0
	}
	if c.applied == nil {
		return DefaultPollSec * time.Second
	}
	return time.Duration(c.applied.PollSec) * time.Second
}

// Poll fetches the config (skipped when the last poll was under 10 s ago), applies a verified new one, and runs
// open test requests. Every failure keeps the last good config.
func (c *Controller) Poll(ctx context.Context, beforeRun bool) {
	if !beforeRun && c.refused {
		return
	}
	if now := c.now(); c.lastPoll.IsZero() || now.Sub(c.lastPoll) >= 10*time.Second {
		c.lastPoll = now
		c.fetch(ctx)
	}
	c.runTests(ctx)
}

func (c *Controller) fetch(ctx context.Context) {
	fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	etag := ""
	if c.applied != nil {
		etag = c.etag
	}
	status, r, err := c.Fetch.Config(fctx, etag)
	if err == nil {
		c.sawDate(r.Date)
	}
	switch {
	case err != nil:
		c.log().Warn("remote config not fetched; keeping the last good one", "err", err.Error())
		return
	case status == 304:
		c.refused = false
		return
	case status == 401:
		c.refused = true
		c.once(slog.LevelError, "remote config refused this credential (401); keeping the last good one")
		return
	case status != 200:
		c.log().Warn("remote config not fetched; keeping the last good one", "status", status)
		return
	}
	c.refused = false
	o := c.Opts
	if c.applied != nil {
		o.MinVersion = c.applied.Version
		o.MinIssuedAt, o.RequireIssued = c.applied.IssuedAt, c.applied.IssuedAt != 0
	}
	o.ServerNow = r.Date
	if o.ServerNow == 0 {
		o.ServerNow = c.now().Unix() // no Date: this machine's clock is all there is
	}
	if Enrolled(o.Credential) {
		o.BoundExit = c.bound
	}
	cfg, err := Open(r, o)
	if err != nil {
		level := slog.LevelWarn
		if errors.Is(err, ErrUnsigned) || errors.Is(err, ErrNoKey) || errors.Is(err, ErrSchema) {
			level = slog.LevelError
		}
		c.once(level, "remote config ignored; keeping the last good one", "err", err.Error())
		return
	}
	if err := c.Store.Save(r); err != nil {
		c.log().Warn("remote config not stored", "err", err.Error())
	}
	if Enrolled(c.Opts.Credential) && c.bound == 0 && cfg.Exit != nil && cfg.Exit.ID > 0 {
		c.bound = cfg.Exit.ID
		if err := c.Store.SaveBinding(Fingerprint(c.Opts.Credential), c.bound); err != nil {
			c.log().Warn("exit binding not stored", "err", err.Error())
		}
		c.log().Info("this agent is bound to its exit", "exit", c.bound)
	}
	changed := c.applied == nil || c.applied.Version != cfg.Version || c.etag != r.ETag
	c.applied, c.etag = cfg, r.ETag
	c.logged = nil
	if changed {
		args := []any{"version", cfg.Version, "paused", cfg.Paused, "remove", cfg.Remove, "poll", cfg.PollSec}
		if cfg.Exit != nil {
			args = append(args, "exit", cfg.Exit.Label)
		}
		c.log().Info("remote config applied", args...)
		if cfg.CustomProblem != "" {
			c.log().Error("remote custom checks ignored (the rest of the config applies)", "err", firstLine(cfg.CustomProblem))
		}
		for _, n := range cfg.Notes {
			c.log().Warn("remote config: " + n)
		}
	}
}

// runTests runs each open test request once and posts its result.
func (c *Controller) runTests(ctx context.Context) {
	if c.applied == nil || c.RunTest == nil {
		return
	}
	if len(c.applied.TestRequests) > 0 && c.Stale() {
		c.once(slog.LevelWarn, "remote custom checks and test requests paused: the last config from the server is over 24 h old")
		return
	}
	if c.done == nil {
		c.done, c.pending = map[string]bool{}, map[string]check.Result{}
	}
	listed := map[string]bool{}
	now := c.serverNow().Unix()
	for _, t := range c.applied.TestRequests {
		listed[t.ID] = true
		if c.done[t.ID] || ctx.Err() != nil {
			continue
		}
		if t.ExpiresAt <= now {
			c.done[t.ID] = true
			continue
		}
		res, ok := c.pending[t.ID]
		if !ok {
			if t.Problem != "" {
				c.log().Error("test request cannot run", "id", t.ID, "err", firstLine(t.Problem))
				res = check.Result{ID: "test", Status: check.Failed, Confidence: check.Signal, Detail: "the check is not valid for this agent"}
			} else {
				c.log().Info("running test request", "id", t.ID, "check", t.Def.ID)
				res = c.RunTest(ctx, t.Def)
			}
		}
		pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		status, err := c.Fetch.TestResult(pctx, t.ID, res)
		cancel()
		switch {
		case err != nil || status >= 500 || status == 429:
			c.pending[t.ID] = res // post again at the next poll, without running it again
			c.log().Warn("test result not posted; retrying at the next poll", "id", t.ID)
		default:
			delete(c.pending, t.ID)
			c.done[t.ID] = true
			if status/100 == 2 {
				c.log().Info("test result posted", "id", t.ID, "status", res.Status)
			} else {
				c.log().Warn("test result not accepted; dropped", "id", t.ID, "status", status)
			}
		}
	}
	// remember finished ids only while they are listed
	for id := range c.done {
		if !listed[id] {
			delete(c.done, id)
		}
	}
	for id := range c.pending {
		if !listed[id] {
			delete(c.pending, id)
		}
	}
}

// TestsOpen reports whether an unfinished, unexpired test request is listed.
func (c *Controller) TestsOpen() bool {
	if c.applied == nil || c.Stale() {
		return false
	}
	now := c.serverNow().Unix()
	for _, t := range c.applied.TestRequests {
		if !c.done[t.ID] && t.ExpiresAt > now {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i] + " ..."
	}
	return s
}
