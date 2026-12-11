package plan

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Envelope is what GET /api/v1/plan returns: the plan's exact bytes and an ed25519 signature over them.
type Envelope struct {
	KID     string `json:"kid"`
	Payload string `json:"payload"` // base64 of the plan JSON
	Sig     string `json:"sig"`     // base64 ed25519 signature of the payload bytes
}

// keys are the plan-signing public keys by id. The release key is set before 0.3.0 ships (scripts/plan-key.mjs in
// the cloud prints it); tests add their own with TestKey.
var keys = map[string]ed25519.PublicKey{}

// ReleaseKeyID and ReleaseKey are the production plan-signing key. Empty until the owner generates it: such a build
// cannot verify plans from the service and says so. BackupKeyID and BackupKey are a second key kept offline, so the
// service can switch to it without an agent release (README «Keys and signatures»).
const (
	ReleaseKeyID = "p1"
	ReleaseKey   = "9axXoXwWjtVk9Fbh3LITzwwQcsjEdYkkep5rRfZuk60="
	BackupKeyID  = "p2"
	BackupKey    = "7t2Vzb729/KeWy4BF03TtgEr5TYmTur5hCvyT741pzw="
)

func init() {
	for id, s := range map[string]string{ReleaseKeyID: ReleaseKey, BackupKeyID: BackupKey} {
		if s == "" {
			continue
		}
		k, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(k) != ed25519.PublicKeySize {
			panic("plan: bad key " + id)
		}
		keys[id] = k
	}
}

// TestKey registers a public key (tests and local development only).
func TestKey(id string, k ed25519.PublicKey) { keys[id] = k }

// Skew is how far the plan's times may be from this machine's clock.
const Skew = 10 * time.Minute

// Open verifies the envelope and returns the plan, validated. now is the local time.
func Open(b []byte, now time.Time) (*Plan, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, errors.New("plan: not a signed plan")
	}
	k, ok := keys[e.KID]
	if !ok {
		if len(keys) == 0 {
			return nil, errors.New("plan: this build has no plan-signing key (a development build)")
		}
		return nil, fmt.Errorf("plan: unknown signing key %q (update this program)", e.KID)
	}
	payload, err1 := base64.StdEncoding.DecodeString(e.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(e.Sig)
	if err1 != nil || err2 != nil || !ed25519.Verify(k, payload, sig) {
		return nil, errors.New("plan: bad signature")
	}
	var p Plan
	dec := json.NewDecoder(bytes.NewReader(payload))
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	if now.Add(Skew).Unix() < p.Issued || now.Add(-Skew).Unix() > p.Expires {
		return nil, errors.New("plan: expired or not yet valid (check this machine's clock)")
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	return &p, nil
}

// Seal signs a plan (tests and the local development server).
func Seal(p *Plan, kid string, priv ed25519.PrivateKey) ([]byte, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{KID: kid, Payload: base64.StdEncoding.EncodeToString(payload), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))})
}
