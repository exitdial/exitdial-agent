// Package remote is the agent's side of cabinet-first setup: the signed remote config
// (verify, keep the last good one, store it), and the controller that polls it and runs test requests.
// Local flags and files always win; that merge happens in the agent command.
package remote

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/engine"
)

// Schema is the config schema this agent understands.
const Schema = 1

// MaxBody caps a config body (custom checks included).
const MaxBody = 1 << 20

// Bounds applied to remote values (the agent's own; the server already clamps to the plan).
const (
	MinPollSec     = 60
	MaxPollSec     = 3600
	DefaultPollSec = 300
	MinIntervalSec = 5 * 60
	MaxIntervalSec = 24 * 60 * 60
	MinTimeoutSec  = 5
	MaxTimeoutSec  = 30
	MaxTests       = 20
)

// Freshness. Ages are measured on the server's clock: the HTTP Date of the same
// response minus the body's issued_at, so a wrong clock on this machine never freezes the config.
const (
	// FreshSkewSec is the tolerance for issued_at ahead of Date, and is added to the freshness window.
	FreshSkewSec = 600
	// StaleAfter stops remote custom checks and test requests when the applied body is older (304s don't refresh it).
	StaleAfter = 24 * time.Hour
	// ClockWarnAfter: a larger difference between this machine's clock and the server's is logged (once a day).
	ClockWarnAfter = 5 * time.Minute
)

// FreshWindow is the oldest a newly fetched body may be, in seconds: max(3 × poll_sec, 900) + FreshSkewSec.
func FreshWindow(pollSec int) int64 { return int64(max(3*pollSec, 900) + FreshSkewSec) }

// Enrolled reports an agent credential (eda_...): its config is bound to one exit (§5.1). A monitor token (ed_...)
// is not: the server picks its exit by the source address.
func Enrolled(credential string) bool { return strings.HasPrefix(credential, "eda_") }

// Headers of a config answer.
var (
	SigHeader      = "X-" + titleName() + "-Config-Signature"
	KeyHeader      = "X-" + titleName() + "-Config-Key"
	UnsignedHeader = "X-" + titleName() + "-Config-Unsigned"
)

func titleName() string { return strings.ToUpper(brand.Name[:1]) + brand.Name[1:] }

// Response is one 200 answer of GET /api/v1/agent/config, as received.
type Response struct {
	Body     []byte `json:"body"`
	Sig      string `json:"sig,omitempty"`
	KID      string `json:"kid,omitempty"`
	ETag     string `json:"etag,omitempty"`
	Unsigned bool   `json:"unsigned,omitempty"`
	// Date is the response's HTTP Date (unix seconds), the server's clock; 0 when absent. Set on 304s too.
	Date int64 `json:"date,omitempty"`
}

// Exit is the exit a credential reports as (informational).
type Exit struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
}

// Update is the update policy.
type Update struct {
	Auto   bool    `json:"auto"`
	Latest *string `json:"latest"`
}

// TestRequest is a one-shot run asked for from the cabinet («Test now»).
type TestRequest struct {
	ID        string          `json:"id"`
	ExpiresAt int64           `json:"expires_at"`
	Check     json.RawMessage `json:"check"`

	// Def is the parsed check; Problem says why it cannot run (then Def is zero).
	Def     engine.Def `json:"-"`
	Problem string     `json:"-"`
}

// Config is a verified config body (schema 1). Pointers are null in the body: "use the local default".
type Config struct {
	Schema       int             `json:"schema"`
	Version      int64           `json:"version"`
	IssuedAt     int64           `json:"issued_at"`
	For          string          `json:"for"`
	PollSec      int             `json:"poll_sec"`
	Remove       bool            `json:"remove"`
	Paused       bool            `json:"paused"`
	Exit         *Exit           `json:"exit"`
	IntervalSec  *int            `json:"interval_sec"`
	Services     *[]string       `json:"services"`
	Family       *string         `json:"family"`
	TimeoutSec   *int            `json:"timeout_sec"`
	Update       Update          `json:"update"`
	Custom       json.RawMessage `json:"custom"`
	TestRequests []TestRequest   `json:"test_requests"`

	// CustomDefs are the parsed custom checks; CustomProblem says why custom was ignored.
	CustomDefs    []engine.Def `json:"-"`
	CustomProblem string       `json:"-"`
	// Notes lists remote values that were out of range or unknown and so ignored or clamped.
	Notes []string `json:"-"`
}

// Fingerprint is the body's "for": hex(sha256("<name>-config:" + credential))[:16].
func Fingerprint(credential string) string {
	sum := sha256.Sum256([]byte(brand.Name + "-config:" + credential))
	return hex.EncodeToString(sum[:])[:16]
}

// Errors from Open. ErrSchema means "update the agent"; ErrUnsigned "the server does not sign yet".
var (
	ErrUnsigned = errors.New("the config is not signed (the server has no signing key yet); ignoring it")
	ErrSchema   = errors.New("the config uses a newer schema; update the agent")
	ErrNoKey    = errors.New("this build has no config-signing key, so it cannot trust a remote config (a development build)")
)

// keys are the config-signing public keys by key id: hex(sha256(raw key))[:16].
var keys = map[string]ed25519.PublicKey{}

// ConfigKey is the production config-signing public key (raw 32 bytes, base64), the Worker's CONFIG_SIGNING_KEY.
// Published at GET /api/v1/agent/config-key (key id c0b0b599f80fbc83)
const ConfigKey = "9SUt9x/qVzNv8Mz8wLDuaRzpcgSwOCBCVie9xXvpwLo="

// ConfigKeyID is ConfigKey's id, as the Worker sends it in the key header.
const ConfigKeyID = "c0b0b599f80fbc83"

// ConfigKeyBackup is a second config-signing public key whose private half is kept offline: if the Worker's key
// leaks, the Worker switches to it without an agent release (README «Keys and signatures»). Empty until the owner makes it.
const ConfigKeyBackup = "TV36GIP/35CzNJ6IQUQl0NkZOtxWS0lNLfrMct0p02o="

func init() {
	for _, s := range []string{ConfigKey, ConfigKeyBackup} {
		if s == "" {
			continue
		}
		k, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(k) != ed25519.PublicKeySize {
			panic("remote: bad config key")
		}
		keys[KeyID(k)] = k
	}
}

// KeyID is a public key's id as the server sends it.
func KeyID(k ed25519.PublicKey) string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:])[:16]
}

// TestKey trusts another public key (tests and local development only).
func TestKey(k ed25519.PublicKey) { keys[KeyID(k)] = k }

// Options for Open.
type Options struct {
	Credential string
	// AllowUnsigned accepts a body without a signature (--dev-unsigned-config, or a loopback API in development).
	// A body that carries a signature is always verified.
	AllowUnsigned bool
	// MinVersion is the applied config's version: a lower one is a replay.
	MinVersion int64
	// MinIssuedAt is the applied config's issued_at: an older body is a replay. RequireIssued refuses a body without
	// issued_at once one with it has been applied (no downgrade).
	MinIssuedAt   int64
	RequireIssued bool
	// ServerNow is the server's time for this answer (its Date, unix seconds). 0 skips the freshness window (a
	// stored body re-verified at start).
	ServerNow int64
	// BoundExit is the exit this enrolled agent is bound to (0: none yet, or a monitor token).
	BoundExit int64
}

// Open verifies a config answer and returns the parsed config. The signature covers the exact body bytes and is
// checked before anything is parsed.
func Open(r Response, o Options) (*Config, error) {
	if len(r.Body) == 0 || len(r.Body) > MaxBody {
		return nil, errors.New("config body is empty or too large")
	}
	if r.Sig == "" {
		if !o.AllowUnsigned {
			return nil, ErrUnsigned
		}
	} else {
		k, ok := keys[r.KID]
		if !ok {
			if len(keys) == 0 {
				return nil, ErrNoKey
			}
			return nil, fmt.Errorf("config signed with an unknown key %q; update the agent", clip(r.KID, 20))
		}
		sig, err := base64.StdEncoding.DecodeString(r.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(k, r.Body, sig) {
			return nil, errors.New("config signature is not valid")
		}
	}
	var c Config
	if err := json.NewDecoder(bytes.NewReader(r.Body)).Decode(&c); err != nil {
		return nil, errors.New("config is not valid JSON")
	}
	if c.Schema != Schema {
		return nil, ErrSchema
	}
	if c.For != Fingerprint(o.Credential) {
		return nil, errors.New("config is not for this agent's credential")
	}
	if c.Version < 0 || c.Version < o.MinVersion {
		return nil, fmt.Errorf("config version %d is older than the applied %d (a replay); ignoring it", c.Version, o.MinVersion)
	}
	c.normalize()
	if err := c.fresh(o); err != nil {
		return nil, err
	}
	return &c, nil
}

// fresh applies §5.1: issued_at within the window of the server's Date, never older than the applied body's, never
// dropped once seen; and an enrolled agent's exit binding.
func (c *Config) fresh(o Options) error {
	switch {
	case c.IssuedAt == 0 && o.RequireIssued:
		return errors.New("config has no issued_at although an earlier one had (a downgrade or replay); ignoring it")
	case c.IssuedAt != 0 && c.IssuedAt < o.MinIssuedAt:
		return fmt.Errorf("config was issued before the applied one (%d < %d, a replay); ignoring it", c.IssuedAt, o.MinIssuedAt)
	case c.IssuedAt != 0 && o.ServerNow != 0 && c.IssuedAt > o.ServerNow+FreshSkewSec:
		return fmt.Errorf("config is issued %d s after the server's Date; ignoring it", c.IssuedAt-o.ServerNow)
	case c.IssuedAt != 0 && o.ServerNow != 0 && o.ServerNow-c.IssuedAt > FreshWindow(c.PollSec):
		return fmt.Errorf("config is %d s old by the server's Date (over %d s: replayed or held back); ignoring it", o.ServerNow-c.IssuedAt, FreshWindow(c.PollSec))
	}
	if o.BoundExit != 0 && c.Exit != nil && c.Exit.ID != o.BoundExit {
		return fmt.Errorf("config is for exit %d, but this agent is bound to exit %d; ignoring it", c.Exit.ID, o.BoundExit)
	}
	return nil
}

var (
	serviceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	testIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,40}$`)
)

func (c *Config) note(f string, a ...any) { c.Notes = append(c.Notes, fmt.Sprintf(f, a...)) }

// normalize clamps and checks every applied value; nothing out of range is ever applied.
func (c *Config) normalize() {
	switch {
	case c.PollSec == 0:
		c.PollSec = DefaultPollSec
	case c.PollSec < MinPollSec:
		c.PollSec = MinPollSec
	case c.PollSec > MaxPollSec:
		c.PollSec = MaxPollSec
	}
	if c.IntervalSec != nil {
		v := min(max(*c.IntervalSec, MinIntervalSec), MaxIntervalSec)
		if v != *c.IntervalSec {
			c.note("interval_sec %d clamped to %d", *c.IntervalSec, v)
		}
		c.IntervalSec = &v
	}
	if c.TimeoutSec != nil {
		v := min(max(*c.TimeoutSec, MinTimeoutSec), MaxTimeoutSec)
		c.TimeoutSec = &v
	}
	if c.Family != nil && *c.Family != "auto" && *c.Family != "4" && *c.Family != "6" {
		c.note("family %q ignored", clip(*c.Family, 10))
		c.Family = nil
	}
	if c.Services != nil {
		var ok []string
		for _, id := range *c.Services {
			if serviceRe.MatchString(id) && len(ok) < 500 {
				ok = append(ok, id)
			}
		}
		if ok == nil {
			ok = []string{}
		}
		c.Services = &ok
	}
	if len(c.Custom) > 0 && string(c.Custom) != "null" {
		defs, err := ParseChecks(c.Custom)
		if err != nil {
			c.CustomProblem = err.Error()
		} else {
			c.CustomDefs = defs
		}
	}
	if len(c.TestRequests) > MaxTests {
		c.TestRequests = c.TestRequests[:MaxTests]
	}
	for i := range c.TestRequests {
		t := &c.TestRequests[i]
		if !testIDRe.MatchString(t.ID) {
			t.Problem = "bad id"
			continue
		}
		wrapped := append(append([]byte(`{"version":1,"checks":[`), t.Check...), "]}"...)
		defs, err := ParseChecks(wrapped)
		if err != nil {
			t.Problem = err.Error()
			continue
		}
		t.Def = defs[0]
	}
}

// ParseChecks validates cabinet custom checks: the rules-file format, checked by the engine like a local file,
// plus the cabinet's own limits: GET or HEAD only, no request body.
func ParseChecks(raw []byte) ([]engine.Def, error) {
	defs, err := engine.Parse(raw)
	if err != nil {
		return nil, err
	}
	for _, d := range defs {
		m := strings.ToUpper(d.Request.Method)
		if m != "" && m != "GET" && m != "HEAD" {
			return nil, fmt.Errorf("check %s: remote checks may only use GET or HEAD", d.ID)
		}
		if d.Request.Body != "" {
			return nil, fmt.Errorf("check %s: remote checks send no request body", d.ID)
		}
	}
	// cabinet checks: public targets only, secrets only for origins granted on this machine (engine.Def.IsRemote)
	return engine.Remote(defs), nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
