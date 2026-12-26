package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const pinDigest = "sha256:" // + 64 hex, see hookAuthz

// hookAuthz turns the good skill authorization into what skgate issues for a hook: artifact_kind hook, one use, short life, digest pin.
func hookAuthz(p map[string]any) {
	p["artifact_kind"] = KindHook
	p["executables"] = []map[string]any{{"command": "echo", "path": hostAbs("bin", "echo"), "sha256": pinDigest + strings.Repeat("c", 64)}}
}

func TestSkillAuthorizationHasNoArtifactKindMember(t *testing.T) {
	s := newSigner(t)
	a, err := VerifyAuthorizationV1(signAuthz(s, nil), SingleKey(s.pub), "production", dig, "run-1", now)
	if err != nil || a.Kind() != KindSkill || a.ArtifactKind != "" {
		t.Fatalf("skill authorization: %v kind=%q wire=%q", err, a.Kind(), a.ArtifactKind)
	}
	raw, _ := json.Marshal(a)
	if strings.Contains(string(raw), "artifact_kind") {
		t.Fatalf("a skill authorization must stay byte-compatible (no artifact_kind member): %s", raw)
	}
}

func TestHookAuthorizationVerifies(t *testing.T) {
	s := newSigner(t)
	a, err := VerifyAuthorizationV1(signAuthz(s, hookAuthz), SingleKey(s.pub), "production", dig, "run-1", now)
	if err != nil || a.Kind() != KindHook {
		t.Fatalf("hook authorization: %v kind=%q", err, a.Kind())
	}
}

func TestArtifactKindFailsClosed(t *testing.T) {
	s := newSigner(t)
	for name, c := range map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"explicit skill is not canonical": {func(p map[string]any) { p["artifact_kind"] = "skill" }, "unknown artifact_kind"},
		"unknown kind":                    {func(p map[string]any) { p["artifact_kind"] = "plugin" }, "unknown artifact_kind"},
		"upper case":                      {func(p map[string]any) { p["artifact_kind"] = "Hook" }, "unknown artifact_kind"},
		"wrong type":                      {func(p map[string]any) { p["artifact_kind"] = 1 }, "payload"},
		"hook with two uses":              {func(p map[string]any) { hookAuthz(p); p["max_uses"] = 2 }, "single-use"},
		"hook living ten minutes": {func(p map[string]any) {
			hookAuthz(p)
			p["expires_at"] = now.Add(9 * time.Minute).Format(time.RFC3339)
		}, "at most"},
		"hook without pin": {func(p map[string]any) { hookAuthz(p); delete(p, "executables") }, "not pinned by sha256"},
		"hook with a path-only pin": {func(p map[string]any) {
			hookAuthz(p)
			p["executables"] = []map[string]any{{"command": "echo", "path": hostAbs("bin", "echo")}}
		}, "not pinned by sha256"},
	} {
		_, err := VerifyAuthorizationV1(signAuthz(s, c.mutate), SingleKey(s.pub), "production", dig, "run-1", now)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", name, err, c.want)
		}
	}
}

func TestDecisionArtifactKind(t *testing.T) {
	s := newSigner(t)
	d, err := VerifyDecisionV1(sign(t, s, nil), SingleKey(s.pub), "production", dig, now)
	if err != nil || d.Kind() != KindSkill {
		t.Fatalf("skill decision: %v %q", err, d.Kind())
	}
	h, err := VerifyDecisionV1(sign(t, s, func(p map[string]any) { p["artifact_kind"] = KindHook }), SingleKey(s.pub), "production", dig, now)
	if err != nil || h.Kind() != KindHook {
		t.Fatalf("hook decision: %v %q", err, h.Kind())
	}
	for _, bad := range []string{"skill", "plugin", "HOOK"} {
		if _, err := VerifyDecisionV1(sign(t, s, func(p map[string]any) { p["artifact_kind"] = bad }), SingleKey(s.pub), "production", dig, now); err == nil || !strings.Contains(err.Error(), "unknown artifact_kind") {
			t.Errorf("decision with artifact_kind %q: %v", bad, err)
		}
	}
}

// Kind confusion in both directions between the admission decision and the execution authorization.
func TestBindDecisionToAuthorizationBindsTheKind(t *testing.T) {
	skillD := DecisionPayloadV1{DecisionID: "dec-1", Environment: "production", ArtifactDigest: dig}
	hookD := skillD
	hookD.ArtifactKind = KindHook
	skillA := AuthorizationPayloadV1{DecisionID: "dec-1", Environment: "production", ArtifactDigest: dig}
	hookA := skillA
	hookA.ArtifactKind = KindHook
	if err := BindDecisionToAuthorization(skillD, skillA); err != nil {
		t.Fatalf("skill/skill: %v", err)
	}
	if err := BindDecisionToAuthorization(hookD, hookA); err != nil {
		t.Fatalf("hook/hook: %v", err)
	}
	if err := BindDecisionToAuthorization(skillD, hookA); err == nil || !strings.Contains(err.Error(), "artifact kinds") {
		t.Fatalf("a skill decision was bound to a hook authorization: %v", err)
	}
	if err := BindDecisionToAuthorization(hookD, skillA); err == nil || !strings.Contains(err.Error(), "artifact kinds") {
		t.Fatalf("a hook decision was bound to a skill authorization: %v", err)
	}
	// an unverified payload with an unknown kind is neither kind
	odd := AuthorizationPayloadV1{ArtifactKind: "plugin"}
	if odd.Kind() == KindSkill || odd.Kind() == KindHook {
		t.Fatalf("unknown wire kind mapped to %q", odd.Kind())
	}
}
