package policy

import (
	"errors"
	"fmt"
	"time"
)

// Artifact kinds (skillspec docs/artifact-kinds.md, skgate docs/DECISION_CONTRACT.md "Artifact kind"). skgate derives the kind from the signed
// scan evidence and signs it into the admission decision and into every execution authorization derived from it. On the wire the member
// artifact_kind is ABSENT for a skill and "hook" for a hook; any other value (including an explicit "skill") is refused, so there is exactly one
// encoding per kind. A skill authorization never runs as a hook and a hook authorization never runs as a skill.
const (
	KindSkill = "skill"
	KindHook  = "hook"

	// maxHookAuthorizationLifetime is the longest lifetime of a hook authorization (skgate api.MaxHookAuthorizationTTL).
	maxHookAuthorizationLifetime = 5 * time.Minute
)

// ValidArtifactKind reports whether k is a kind this runtime can be asked to run (the value of --artifact-kind).
func ValidArtifactKind(k string) bool { return k == KindSkill || k == KindHook }

// kindOfWire maps the signed artifact_kind member to the kind. Fail closed on everything but the two canonical encodings.
func kindOfWire(wire string) (string, error) {
	switch wire {
	case "":
		return KindSkill, nil
	case KindHook:
		return KindHook, nil
	}
	return "", fmt.Errorf("unknown artifact_kind %q (absent means skill, %q means hook)", wire, KindHook)
}

// Kind is the artifact kind this authorization was issued for.
func (a AuthorizationPayloadV1) Kind() string { return kindOrRaw(a.ArtifactKind) }

// Kind is the artifact kind this decision admits.
func (d DecisionPayloadV1) Kind() string { return kindOrRaw(d.ArtifactKind) }

// kindOrRaw never turns an unknown wire value into a known kind: a payload that was not verified compares unequal to both kinds.
func kindOrRaw(wire string) string {
	if k, err := kindOfWire(wire); err == nil {
		return k
	}
	return "invalid:" + wire
}

// checkHookAuthorization is what a hook authorization must be beyond a valid execution authorization: one use, a short life, and every command
// pinned to a binary by digest. skgate issues nothing else for a hook; a runtime that accepted less would let a forged-policy or replayed
// authorization run a hook more than once or with another binary.
func checkHookAuthorization(p AuthorizationPayloadV1, iss, exp time.Time) error {
	if p.MaxUses != 1 {
		return fmt.Errorf("a hook authorization is single-use, this one has max_uses %d", p.MaxUses)
	}
	if exp.Sub(iss) > maxHookAuthorizationLifetime {
		return fmt.Errorf("a hook authorization lives at most %s, this one %s", maxHookAuthorizationLifetime, exp.Sub(iss))
	}
	for _, c := range p.Commands {
		pin, ok := p.PinFor(c)
		if !ok || pin.SHA256 == "" {
			return fmt.Errorf("a hook authorization pins every command to an executable digest; %q is not pinned by sha256", c)
		}
	}
	return nil
}

var errKindUnbound = errors.New("the decision and the authorization name different artifact kinds")
