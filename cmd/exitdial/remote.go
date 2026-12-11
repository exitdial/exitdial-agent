package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"exitdial.com/checker/internal/agent"
	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
	"exitdial.com/checker/internal/remote"
	"exitdial.com/checker/internal/update"
)

// Exit codes of the agent beyond the usual: removed in the cabinet (the installer's unit does not restart on it,
// and its stop hook removes the credential and disables the unit).
const exitRemoved = 79

// exitUpdate: a verified newer release is staged in the state directory; the installer unit's stop hook verifies it
// again and installs it, and the unit restarts the agent.
const exitUpdate = 80

// UpdateHookEnv is set to 1 by the installer's unit, whose stop hook installs staged updates. Without it the agent
// only logs that a newer release exists.
const UpdateHookEnv = "EXITDIAL_UPDATE_HOOK"

// EnrollEnv carries the enrollment key (like --enroll).
const EnrollEnv = "EXITDIAL_ENROLL"

// Files in the state directory.
const (
	credentialFile = "agent-credential" // the eda_ credential when the agent enrolled itself
	removedFile    = "removed"          // this exit was removed in the cabinet: never enrol again from here
)

var enrollKeyRe = regexp.MustCompile(`^edk_[A-Za-z0-9_-]{43}$`)

// hostname is this machine's name as enrolment sends it: 1-253 of A-Z a-z 0-9 . _ -.
func hostname() string {
	h, _ := os.Hostname()
	h = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		}
		return '-'
	}, strings.TrimSpace(h))
	h = strings.Trim(h, ".-")
	if len(h) > 253 {
		h = h[:253]
	}
	if h == "" {
		h = "agent"
	}
	return h
}

// readCredential reads a stored credential file (first line).
func readCredential(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	tok := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	return tok, tokenRe.MatchString(tok)
}

// writeCredential stores the credential readable by this user only, atomically.
func writeCredential(path, tok string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".credential-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(tok + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// errEnrollFatal marks an enrolment answer that retrying cannot fix (bad key, bad hostname or version).
var errEnrollFatal = errors.New("enrolment refused")

// enroll trades the key for the exit's credential and stores it. With wait set it retries rate limits, the plan
// limit and network errors (a container keeps trying); otherwise one attempt.
func enroll(ctx context.Context, a *api.Client, key, path string, wait bool, log *slog.Logger, sleep func(context.Context, time.Duration) error) (string, error) {
	req := api.EnrollRequest{Key: key, Hostname: hostname(), Version: enrollVersion(), OS: runtime.GOOS}
	for attempt := 1; ; attempt++ {
		ectx, cancel := context.WithTimeout(ctx, 20*time.Second)
		r, err := a.Enroll(ectx, req)
		cancel()
		if err == nil {
			if err := writeCredential(path, r.Token); err != nil {
				return "", fmt.Errorf("enrolled, but the credential could not be stored in %s: %w (run the command again after fixing this; the next enrolment replaces this one)", path, err)
			}
			log.Info("enrolled", "hostname", req.Hostname, "label", r.Label, "credential", path)
			return r.Token, nil
		}
		var ae *api.Error
		delay := agent.Backoff(attempt)
		if errors.As(err, &ae) {
			switch ae.Status {
			case 401:
				return "", fmt.Errorf("%w: the enrollment key is not valid (it may have been reset); copy the install command again from Add servers", errEnrollFatal)
			case 422:
				return "", fmt.Errorf("%w: %s %s", errEnrollFatal, ae.Code, ae.Message)
			case 403:
				log.Error("enrolment refused: the plan's IP limit is reached; remove an exit or upgrade in the cabinet", "code", ae.Code)
				delay = time.Hour
			case 429:
				if ae.RetryAfter > 0 {
					delay = ae.RetryAfter
				}
			}
		}
		if !wait {
			return "", fmt.Errorf("enrolment failed: %w", err)
		}
		log.Warn("enrolment failed; retrying", "in", delay.String(), "err", err.Error())
		if sleep(ctx, delay) != nil {
			return "", ctx.Err()
		}
	}
}

// enrollVersion is the version as the server accepts it (a development build says 0.0.0-dev).
func enrollVersion() string {
	if regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]{0,31}$`).MatchString(version) {
		return version
	}
	return "0.0.0-dev"
}

// inContainer reports a Docker or Podman container, where a stopped agent would be started again by the
// restart policy (so a removed agent idles instead of exiting).
func inContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// localSet records which settings were given locally: those always win over the cabinet's.
type localSet struct {
	every, only, family, timeout bool
	everyV                       time.Duration
	onlyV                        string
	famV                         check.Family
	timeoutV                     time.Duration
}

// remoteAgent joins the controller, local flags and the collector.
type remoteAgent struct {
	ctl   *remote.Controller
	local localSet
	upd   *updater
}

// settings are the next run's settings: the cabinet's values where no local flag is set.
func (r *remoteAgent) settings() runSettings {
	s := runSettings{only: r.local.onlyV, fam: r.local.famV, timeout: r.local.timeoutV}
	cfg := r.ctl.Applied()
	if cfg == nil {
		return s
	}
	if !r.local.only && cfg.Services != nil {
		s.only = strings.Join(*cfg.Services, ",")
		s.noBuiltins = len(*cfg.Services) == 0
	}
	if !r.local.family && cfg.Family != nil {
		s.fam = map[string]check.Family{"auto": check.Auto, "4": check.IPv4, "6": check.IPv6}[*cfg.Family]
	}
	if !r.local.timeout && cfg.TimeoutSec != nil {
		s.timeout = time.Duration(*cfg.TimeoutSec) * time.Second
	}
	s.remoteCustom = r.ctl.RemoteChecks()
	return s
}

func (r *remoteAgent) Poll(ctx context.Context, beforeRun bool) {
	r.ctl.Poll(ctx, beforeRun)
	if r.upd != nil {
		r.upd.check(ctx, r.ctl.Applied())
	}
}

func (r *remoteAgent) State() agent.RemoteState {
	cfg := r.ctl.Applied()
	st := agent.RemoteState{PollEvery: r.ctl.PollEvery(), Update: r.upd != nil && r.upd.staged}
	if cfg == nil {
		return st
	}
	st.Paused, st.Remove = cfg.Paused, cfg.Remove
	if !r.local.every && cfg.IntervalSec != nil {
		st.Every = time.Duration(*cfg.IntervalSec) * time.Second
	}
	return st
}

// fetcher sends config polls and test results with the credential, over the family of the runs.
type fetcher struct {
	apiFor func() *api.Client
	cred   string
}

func (f fetcher) Config(ctx context.Context, etag string) (int, remote.Response, error) {
	return f.apiFor().AgentConfig(ctx, f.cred, etag)
}

func (f fetcher) TestResult(ctx context.Context, id string, r check.Result) (int, error) {
	return f.apiFor().TestResult(ctx, f.cred, id, r)
}

// runTest runs one test request from the cabinet: a remote check, so public targets only and secrets only for
// granted origins, whatever --allow-private-targets says.
func runTest(ctx context.Context, d engine.Def, fam check.Family, log *slog.Logger) check.Result {
	res := engine.Run(ctx, engine.Remote([]engine.Def{d}), engineOptions(fam, "", false, log))
	if len(res) == 0 {
		return check.Result{Status: check.Unknown, Confidence: check.Signal, Detail: "did not run"}
	}
	return res[0].Result
}

// removed handles «remove» from the cabinet: the agent's own credential and stored config go, a marker stays so
// the agent never enrols again from here. Under systemd the unit's stop hook removes the installer's credential
// and disables the unit (exit code exitRemoved); in a container the agent idles.
func removed(ctx context.Context, dir, cred string, log *slog.Logger, sleep func(context.Context, time.Duration) error) int {
	if dir != "" {
		if tok, ok := readCredential(filepath.Join(dir, credentialFile)); ok && tok == cred {
			os.Remove(filepath.Join(dir, credentialFile))
		}
		remote.Store{Dir: dir}.Clear()
		_ = os.WriteFile(filepath.Join(dir, removedFile), []byte(remote.Fingerprint(cred)+"\n"), 0o600)
	}
	if os.Getenv("INVOCATION_ID") == "" && inContainer() {
		for {
			log.Warn("this exit was removed in the cabinet; nothing runs here any more and this container can be deleted")
			if sleep(ctx, time.Hour) != nil {
				return 0
			}
		}
	}
	log.Warn("this exit was removed in the cabinet; its credential and settings are deleted here")
	return exitRemoved
}

// wasRemoved reports the marker left by a removal (for the given credential, or any when cred is empty).
func wasRemoved(dir, cred string) bool {
	if dir == "" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, removedFile))
	if err != nil {
		return false
	}
	return cred == "" || strings.TrimSpace(string(b)) == remote.Fingerprint(cred)
}

// updater stages a newer signed release when the cabinet allows self-update (update.auto), no local
// --no-auto-update says otherwise, and the installer's unit has the hook that installs it.
type updater struct {
	dir, current string
	allowed      bool // --no-auto-update not given
	hook         bool // the installer's unit ($EXITDIAL_UPDATE_HOOK=1), not a container
	log          *slog.Logger
	now          func() time.Time
	stage        func(ctx context.Context, dir, version string) error
	next         map[string]time.Time // per version: no download before this time
	noted        string
	staged       bool
}

const (
	// updateRetry is how long a failed download of one version waits before the next try.
	updateRetry = 6 * time.Hour
	// installRetry is how long a version that was staged but not installed (the hook refused it, see its lines in the
	// journal) waits before it is downloaded again. Without it every restart would download it again and stop the
	// agent at once, so no check would ever run.
	installRetry = 24 * time.Hour
	// stageTimeout bounds one download, so a stalled server cannot hold up the agent's runs.
	stageTimeout = 10 * time.Minute
	// attemptFile in the state directory records the version last staged for the hook and when ("<version> <unix>").
	attemptFile = "update-attempt"
)

func newUpdater(dir, current string, allowed bool, log *slog.Logger, now func() time.Time) *updater {
	if now == nil {
		now = time.Now
	}
	update.UserAgent = (&api.Client{Version: current, Mode: api.ModeAgent}).UserAgent()
	u := &updater{dir: dir, current: current, allowed: allowed, log: log, now: now, stage: update.Stage,
		hook: os.Getenv(UpdateHookEnv) == "1" && !inContainer(), next: map[string]time.Time{}}
	u.lastAttempt()
	return u
}

// lastAttempt reads the record of the last staged release: still not running it means the hook did not install it.
func (u *updater) lastAttempt() {
	if u.dir == "" {
		return
	}
	p := filepath.Join(u.dir, attemptFile)
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	f := strings.Fields(string(b))
	var at int64
	if len(f) == 2 {
		_, err = fmt.Sscan(f[1], &at)
	}
	if len(f) != 2 || err != nil || !update.Newer(f[0], u.current) {
		if len(f) == 2 && f[0] == u.current {
			u.log.Info("self-update installed", "version", u.current)
		}
		os.Remove(p) // installed (or unreadable): nothing to hold back
		return
	}
	retry := time.Unix(at, 0).Add(installRetry)
	u.next[f[0]] = retry
	if retry.After(u.now()) {
		u.log.Warn("the self-update staged last time was not installed (see the agent-hook lines in the journal); it is downloaded again later",
			"version", f[0], "current", u.current, "retry_in", retry.Sub(u.now()).Round(time.Minute).String())
	}
}

func (u *updater) check(ctx context.Context, cfg *remote.Config) {
	if u.staged || cfg == nil || cfg.Update.Latest == nil || !update.Newer(*cfg.Update.Latest, u.current) {
		return
	}
	v := *cfg.Update.Latest
	if !cfg.Update.Auto || !u.allowed || !u.hook || u.dir == "" {
		if u.noted != v {
			u.noted = v
			how := "re-run the install command to update"
			switch {
			case inContainer():
				how = "pull the new image"
			case cfg.Update.Auto && !u.allowed:
				how = "self-update is off here (--no-auto-update)"
			}
			u.log.Info("a newer release is available", "version", v, "current", u.current, "update", how)
		}
		return
	}
	if u.now().Before(u.next[v]) {
		return
	}
	u.next[v] = u.now().Add(updateRetry)
	sctx, cancel := context.WithTimeout(ctx, stageTimeout)
	err := u.stage(sctx, u.dir, v)
	cancel()
	if err != nil {
		u.log.Warn("self-update failed; the current version keeps running", "version", v, "error", err.Error())
		return
	}
	if err := os.WriteFile(filepath.Join(u.dir, attemptFile), []byte(fmt.Sprintf("%s %d\n", v, u.now().Unix())), 0o600); err != nil {
		// without the record a refused install could repeat on every restart: do not install this time
		update.Clear(u.dir)
		u.log.Warn("self-update not started: cannot write to the state directory", "error", err.Error())
		return
	}
	u.staged = true
	u.log.Info("self-update: release downloaded and verified", "version", v)
}
