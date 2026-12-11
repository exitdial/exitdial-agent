package plan

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// OpenPayload verifies a signed envelope other than a plan (the reachability target list, for one) with the same
// keys as Open, and returns its payload bytes. The payload must be a JSON object whose "kind" is kind, so a plan
// can never pass for another document, nor another document for a plan (a plan has no kind, and Open refuses a
// payload without services).
func OpenPayload(b []byte, kind string) ([]byte, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("%s: not a signed document", kind)
	}
	k, ok := keys[e.KID]
	if !ok {
		if len(keys) == 0 {
			return nil, fmt.Errorf("%s: this build has no signing key (a development build)", kind)
		}
		return nil, fmt.Errorf("%s: unknown signing key %q (update this program)", kind, e.KID)
	}
	payload, err1 := base64.StdEncoding.DecodeString(e.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(e.Sig)
	if err1 != nil || err2 != nil || len(k) != ed25519.PublicKeySize || !ed25519.Verify(k, payload, sig) {
		return nil, fmt.Errorf("%s: bad signature", kind)
	}
	var head struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(payload, &head); err != nil {
		return nil, fmt.Errorf("%s: %w", kind, err)
	}
	if head.Kind != kind {
		return nil, errors.New(kind + ": the signed document is of another kind")
	}
	return payload, nil
}

// SealPayload signs any payload (tests and the local development server).
func SealPayload(payload []byte, kid string, priv ed25519.PrivateKey) ([]byte, error) {
	return json.Marshal(Envelope{KID: kid, Payload: base64.StdEncoding.EncodeToString(payload), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))})
}
