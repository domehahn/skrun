package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// TrustedKey is one skgate decision verification key with its validity window. Rotation: publish the new key (not_before = cut-over time) next to
// the old one (not_after = end of its last decision), later mark the old one revoked or remove it. A revoked key verifies nothing, whatever its
// window says. Signatures are checked against the keys of this set only; the key id inside an envelope is never trusted by itself.
type TrustedKey struct {
	KeyID     string            `json:"key_id"`
	PublicHex string            `json:"public_key_hex"`
	NotBefore string            `json:"not_before,omitempty"`
	NotAfter  string            `json:"not_after,omitempty"`
	Revoked   bool              `json:"revoked,omitempty"`
	pub       ed25519.PublicKey `json:"-"`
	notBefore time.Time
	notAfter  time.Time
}

// KeySet is the set of skgate keys a runtime accepts.
type KeySet struct{ keys []TrustedKey }

// SingleKey is a set of one never-expiring key (the original --skgate-key-file form).
func SingleKey(pub ed25519.PublicKey) KeySet {
	return KeySet{keys: []TrustedKey{{KeyID: KeyIDOf(pub), pub: pub}}}
}

// Empty reports whether the set can verify nothing.
func (ks KeySet) Empty() bool { return len(ks.keys) == 0 }

// ParseKeySet reads either a single hex public key (64 hex characters) or {"keys":[{key_id, public_key_hex, not_before, not_after, revoked}]}.
func ParseKeySet(b []byte) (KeySet, error) {
	txt := strings.TrimSpace(string(b))
	if !strings.HasPrefix(txt, "{") {
		raw, err := hex.DecodeString(txt)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return KeySet{}, errors.New("key file must be a hex-encoded 32-byte Ed25519 public key or a JSON key set")
		}
		return SingleKey(ed25519.PublicKey(raw)), nil
	}
	var doc struct {
		Keys []TrustedKey `json:"keys"`
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(txt)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return KeySet{}, fmt.Errorf("key set: %w", err)
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > 32 {
		return KeySet{}, errors.New("key set must contain between 1 and 32 keys")
	}
	seen := map[string]bool{}
	for i := range doc.Keys {
		k := &doc.Keys[i]
		raw, err := hex.DecodeString(k.PublicHex)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return KeySet{}, fmt.Errorf("key set: key %d: public_key_hex must be a 32-byte Ed25519 key", i)
		}
		k.pub = ed25519.PublicKey(raw)
		if want := KeyIDOf(k.pub); k.KeyID != want {
			return KeySet{}, fmt.Errorf("key set: key %d: key_id %q is not the id of its public key (%s)", i, k.KeyID, want)
		}
		if seen[k.KeyID] {
			return KeySet{}, fmt.Errorf("key set: duplicate key %s", k.KeyID)
		}
		seen[k.KeyID] = true
		for _, f := range []struct {
			s string
			t *time.Time
		}{{k.NotBefore, &k.notBefore}, {k.NotAfter, &k.notAfter}} {
			if f.s == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, f.s)
			if err != nil {
				return KeySet{}, fmt.Errorf("key set: key %d: %q is not RFC 3339", i, f.s)
			}
			*f.t = t
		}
		if !k.notBefore.IsZero() && !k.notAfter.IsZero() && !k.notAfter.After(k.notBefore) {
			return KeySet{}, fmt.Errorf("key set: key %d: not_after is not after not_before", i)
		}
	}
	return KeySet{keys: doc.Keys}, nil
}

// LoadKeySet reads a key file (see ParseKeySet).
func LoadKeySet(path string) (KeySet, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return KeySet{}, err
	}
	return ParseKeySet(b)
}

func (k TrustedKey) activeAt(t time.Time) bool {
	if k.Revoked {
		return false
	}
	if !k.notBefore.IsZero() && t.Before(k.notBefore) {
		return false
	}
	if !k.notAfter.IsZero() && t.After(k.notAfter) {
		return false
	}
	return true
}

// verify checks the signature(s) of a DSSE envelope over PAE(payloadType, payload). The key must be active both now and at issuedAt (when the
// caller knows it; pass the zero time otherwise). It returns the raw payload bytes and the key that verified.
func (ks KeySet) verify(env DecisionEnvelopeV1, payloadType string, now time.Time) ([]byte, TrustedKey, error) {
	if ks.Empty() {
		return nil, TrustedKey{}, errors.New("no trusted skgate key configured")
	}
	if env.PayloadType != payloadType {
		return nil, TrustedKey{}, fmt.Errorf("payloadType %q is not %q", env.PayloadType, payloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(raw) == 0 {
		return nil, TrustedKey{}, errors.New("payload is not canonical base64")
	}
	signed := pae(env.PayloadType, raw)
	inactive := false
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, k := range ks.keys {
			if !ed25519.Verify(k.pub, signed, sig) {
				continue
			}
			if !k.activeAt(now) {
				inactive = true
				continue
			}
			return raw, k, nil
		}
	}
	if inactive {
		return nil, TrustedKey{}, errors.New("the signing key is revoked or outside its validity window")
	}
	return nil, TrustedKey{}, errors.New("signature verification failed")
}

// VerifySigned verifies a skgate envelope of the given payload type against the key set and decodes its payload strictly into out.
// doc is the bare envelope or a response carrying it under the member named field.
func (ks KeySet) VerifySigned(doc []byte, field, payloadType string, now time.Time, out any) (TrustedKey, error) {
	key, _, err := ks.VerifySignedRaw(doc, field, payloadType, now, out)
	return key, err
}

// VerifySignedRaw is VerifySigned that also returns the exact signed payload bytes (for digests that must be reproducible by the signer's side).
func (ks KeySet) VerifySignedRaw(doc []byte, field, payloadType string, now time.Time, out any) (TrustedKey, []byte, error) {
	env, err := extractEnvelopeField(doc, field)
	if err != nil {
		return TrustedKey{}, nil, err
	}
	raw, key, err := ks.verify(env, payloadType, now)
	if err != nil {
		return TrustedKey{}, nil, err
	}
	if err := rejectDuplicateMembers(raw); err != nil {
		return TrustedKey{}, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return TrustedKey{}, nil, fmt.Errorf("payload: %w", err)
	}
	return key, raw, nil
}

// ActiveAt reports whether the key is not revoked and inside its validity window at t.
func (k TrustedKey) ActiveAt(t time.Time) bool { return k.activeAt(t) }

// DigestOf is sha256:<hex> of b.
func DigestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// KeyEntry is the exported view of one trusted key (for verifiers outside this package, such as receipt verification).
type KeyEntry struct {
	KeyID               string
	Public              ed25519.PublicKey
	NotBefore, NotAfter time.Time
	Revoked             bool
}

// Entries lists the keys of the set.
func (ks KeySet) Entries() []KeyEntry {
	out := make([]KeyEntry, 0, len(ks.keys))
	for _, k := range ks.keys {
		out = append(out, KeyEntry{KeyID: k.KeyID, Public: k.pub, NotBefore: k.notBefore, NotAfter: k.notAfter, Revoked: k.Revoked})
	}
	return out
}
