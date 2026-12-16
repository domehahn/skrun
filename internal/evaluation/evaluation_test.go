package evaluation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/policy"
)

var (
	now    = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	tree   = "sha256:" + strings.Repeat("1", 64)
	pkgDg  = "sha256:" + strings.Repeat("2", 64)
	spec   = "sha256:" + strings.Repeat("3", 64)
	suite  = "sha256:" + strings.Repeat("4", 64)
	runner = "sha256:" + strings.Repeat("5", 64)
	shPin  = "sha256:" + strings.Repeat("6", 64)
)

func pae(t string, p []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(t), t, len(p), p))
}

type fx struct {
	priv ed25519.PrivateKey
	ks   policy.KeySet
}

func newFx(t *testing.T) fx {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return fx{priv, policy.SingleKey(pub)}
}

func (f fx) payload() map[string]any {
	return map[string]any{
		"schema_version": SchemaVersion, "authorization_id": "ea-1", "purpose": "evaluation", "environment": "assurance-eval", "audience": Audience,
		"artifact_digest": tree, "package_digest": pkgDg, "spec_digest": spec, "suite_digest": suite, "runner_key_id": runner, "task_id": "task-1", "run_id": "run-1",
		"issued_at": now.Add(-time.Minute).Format(time.RFC3339), "expires_at": now.Add(30 * time.Minute).Format(time.RFC3339),
		"capabilities": map[string]any{"network": "none", "secrets": []string{}, "production_data": false, "host_credentials": false, "docker_socket": false,
			"workspace_write": false, "model": "scripted",
			"executables": []map[string]string{{"name": "sh", "sha256": shPin}},
			"limits":      map[string]any{"timeout_seconds": 30, "max_memory_mb": 256, "max_pids": 64, "max_output_bytes": 1 << 20, "max_cpu_seconds": 30, "max_executions": 4}},
		"grants":    map[string]any{"execution": false, "admission": false, "promotion": false},
		"issued_by": "assurance-authority", "key_id": policy.KeyIDOf(f.priv.Public().(ed25519.PublicKey)),
	}
}

func (f fx) sign(pt string, p map[string]any) []byte { return f.signAs(f.priv, pt, p) }

func (f fx) signAs(priv ed25519.PrivateKey, pt string, p map[string]any) []byte {
	raw, _ := json.Marshal(p)
	sig := ed25519.Sign(priv, pae(pt, raw))
	env, _ := json.Marshal(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString(raw),
		"signatures": []map[string]string{{"keyid": policy.KeyIDOf(priv.Public().(ed25519.PublicKey)), "sig": base64.StdEncoding.EncodeToString(sig)}}})
	return env
}

func (f fx) expect() Expectation {
	return Expectation{Environment: "assurance-eval", ArtifactDigest: tree, RunnerKeyID: runner, Now: now, Keys: f.ks}
}

func TestValidAuthorizationVerifiesAndYieldsAForcedProfile(t *testing.T) {
	f := newFx(t)
	v, err := Verify(f.sign(PayloadType, f.payload()), f.expect())
	if err != nil {
		t.Fatal(err)
	}
	if v.Payload.AuthorizationID != "ea-1" || v.Payload.RunID != "run-1" || !strings.HasPrefix(v.Digest, "sha256:") {
		t.Fatalf("%+v", v)
	}
	p := v.Profile("/usr/bin/dash")
	if p.AllowNetwork || p.AllowWorkspaceWrite || len(p.AllowedSecrets) != 0 || p.ArtifactDigest != tree || p.TimeoutSeconds != 30 || p.MaxOutputBytes != 1<<20 ||
		len(p.AllowedCommands) != 1 || p.AllowedCommands[0] != "dash" {
		t.Fatalf("profile: %+v", p)
	}
	if l := p.ResourceLimits; l == nil || l.MaxMemoryMB != 256 || l.MaxPIDs != 64 || l.MaxCPUSeconds != 30 || l.MaxFDs <= 0 {
		t.Fatalf("limits: %+v", p.ResourceLimits)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("the forced profile is not a valid runtime policy: %v", err)
	}
	// workspace write only when the authorization grants it
	pl := f.payload()
	pl["capabilities"].(map[string]any)["workspace_write"] = true
	v, err = Verify(f.sign(PayloadType, pl), f.expect())
	if err != nil || !v.Profile("sh").AllowWorkspaceWrite {
		t.Fatalf("workspace write: %v", err)
	}
}

func TestEveryRuleOfSection4RefusesWhenViolated(t *testing.T) {
	f := newFx(t)
	set := func(k string, v any) func(map[string]any) { return func(p map[string]any) { p[k] = v } }
	cap := func(k string, v any) func(map[string]any) {
		return func(p map[string]any) { p["capabilities"].(map[string]any)[k] = v }
	}
	lim := func(k string, v any) func(map[string]any) {
		return func(p map[string]any) { p["capabilities"].(map[string]any)["limits"].(map[string]any)[k] = v }
	}
	for name, c := range map[string]struct {
		mut  func(map[string]any)
		want string
	}{
		"production environment":       {set("environment", "production"), "not this assurance environment"},
		"other assurance environment":  {set("environment", "assurance-other"), "not this assurance environment"},
		"wrong audience":               {set("audience", "skeval-runner"), "audience"},
		"skrun audience of production": {set("audience", "skrun"), "audience"},
		"other artifact":               {set("artifact_digest", "sha256:"+strings.Repeat("9", 64)), "not the tree about to run"},
		"other runner":                 {set("runner_key_id", "sha256:"+strings.Repeat("8", 64)), "another runner"},
		"expired":                      {func(p map[string]any) { p["expires_at"] = now.Add(-time.Second).Format(time.RFC3339) }, "expired"},
		"not yet valid": {func(p map[string]any) {
			p["issued_at"] = now.Add(time.Hour).Format(time.RFC3339)
			p["expires_at"] = now.Add(2 * time.Hour).Format(time.RFC3339)
		}, "not yet valid"},
		"lifetime beyond an hour": {func(p map[string]any) {
			p["issued_at"] = now.Add(-time.Hour).Format(time.RFC3339)
			p["expires_at"] = now.Add(30 * time.Minute).Format(time.RFC3339)
		}, "one hour"},
		"remaining beyond an hour": {func(p map[string]any) {
			p["issued_at"] = now.Format(time.RFC3339)
			p["expires_at"] = now.Add(61 * time.Minute).Format(time.RFC3339)
		}, "one hour"},
		"purpose":                    {set("purpose", "execution"), "purpose"},
		"schema":                     {set("schema_version", "skeval.evaluation-authorization/v2"), "schema_version"},
		"key id lies":                {set("key_id", "sha256:"+strings.Repeat("7", 64)), "key_id"},
		"grants execution":           {func(p map[string]any) { p["grants"].(map[string]any)["execution"] = true }, "grants no execution"},
		"grants admission":           {func(p map[string]any) { p["grants"].(map[string]any)["admission"] = true }, "grants no execution"},
		"grants promotion":           {func(p map[string]any) { p["grants"].(map[string]any)["promotion"] = true }, "grants no execution"},
		"network any":                {cap("network", "any"), "network"},
		"network stub-only":          {cap("network", "stub-only"), "stub-only"},
		"secrets":                    {cap("secrets", []string{"TOKEN"}), "secrets"},
		"production data":            {cap("production_data", true), "never granted"},
		"host credentials":           {cap("host_credentials", true), "never granted"},
		"docker socket":              {cap("docker_socket", true), "never granted"},
		"unknown model":              {cap("model", "remote"), "model"},
		"provider without budget":    {cap("model", "provider"), "model_budget"},
		"timeout too long":           {lim("timeout_seconds", 601), "limits"},
		"memory too large":           {lim("max_memory_mb", 4097), "limits"},
		"no pids limit":              {lim("max_pids", 0), "limits"},
		"pids too large":             {lim("max_pids", 513), "limits"},
		"output too large":           {lim("max_output_bytes", 17<<20), "limits"},
		"no cpu limit":               {lim("max_cpu_seconds", 0), "limits"},
		"no execution budget":        {lim("max_executions", 0), "limits"},
		"execution budget too large": {lim("max_executions", 257), "limits"},
		"bad spec digest":            {set("spec_digest", "sha256:abc"), "digest"},
		"bad run id":                 {set("run_id", "../x"), "plain identifiers"},
		"unknown member":             {set("grants_everything", true), "unknown field"},
	} {
		p := f.payload()
		c.mut(p)
		if _, err := Verify(f.sign(PayloadType, p), f.expect()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.want)
		}
	}
}

func TestOnlyTheEvaluationAuthorizerMaySignAndOnlyThisPayloadTypeCounts(t *testing.T) {
	f := newFx(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	// foreign signer
	if _, err := Verify(f.signAs(other, PayloadType, f.payload()), f.expect()); err == nil {
		t.Error("an authorization signed by a key that is not a trusted evaluation-authorizer verified")
	}
	// skgate payload types never verify as an evaluation authorization
	for _, pt := range []string{policy.AuthorizationPayloadType, policy.DecisionPayloadType, "application/vnd.skeval.evaluation-record.v1+json", "application/vnd.skeval.verified-evaluation.v1+json", ""} {
		if _, err := Verify(f.sign(pt, f.payload()), f.expect()); err == nil || !strings.Contains(err.Error(), "payloadType") {
			t.Errorf("payload type %q: %v", pt, err)
		}
	}
	// no key configured, bad environment, missing runner id
	e := f.expect()
	e.Keys = policy.KeySet{}
	if _, err := Verify(f.sign(PayloadType, f.payload()), e); err == nil {
		t.Error("verified without a trusted key")
	}
	e = f.expect()
	e.Environment = "production"
	if _, err := Verify(f.sign(PayloadType, f.payload()), e); err == nil || !strings.Contains(err.Error(), "assurance-") {
		t.Errorf("production environment: %v", err)
	}
	e = f.expect()
	e.RunnerKeyID = ""
	if _, err := Verify(f.sign(PayloadType, f.payload()), e); err == nil {
		t.Error("verified without a runner key id")
	}
	// tampered payload / duplicate member
	env := string(f.sign(PayloadType, f.payload()))
	if _, err := Verify([]byte(strings.Replace(env, `"payload":"`, `"payload":"A`, 1)), f.expect()); err == nil {
		t.Error("tampered payload verified")
	}
	raw, _ := json.Marshal(f.payload())
	dup := strings.Replace(string(raw), `"purpose":"evaluation"`, `"purpose":"execution","purpose":"evaluation"`, 1)
	sig := ed25519.Sign(f.priv, pae(PayloadType, []byte(dup)))
	denv, _ := json.Marshal(map[string]any{"payloadType": PayloadType, "payload": base64.StdEncoding.EncodeToString([]byte(dup)),
		"signatures": []map[string]string{{"keyid": policy.KeyIDOf(f.priv.Public().(ed25519.PublicKey)), "sig": base64.StdEncoding.EncodeToString(sig)}}})
	if _, err := Verify(denv, f.expect()); err == nil {
		t.Error("duplicate member accepted")
	}
}

func TestNarrowedProfileOnlyNarrows(t *testing.T) {
	f := newFx(t)
	pl := f.payload()
	pl["capabilities"].(map[string]any)["workspace_write"] = true
	v, err := Verify(f.sign(PayloadType, pl), f.expect())
	if err != nil {
		t.Fatal(err)
	}
	p, err := v.NarrowedProfile("sh", Narrow{TimeoutSeconds: 5, MaxOutputBytes: 100, MaxMemoryMB: 64, MaxPIDs: 8, NoWorkspaceWrite: true})
	if err != nil || p.TimeoutSeconds != 5 || p.MaxOutputBytes != 100 || p.ResourceLimits.MaxMemoryMB != 64 || p.ResourceLimits.MaxPIDs != 8 || p.AllowWorkspaceWrite {
		t.Fatalf("%+v %v", p, err)
	}
	for name, n := range map[string]Narrow{"timeout": {TimeoutSeconds: 31}, "output": {MaxOutputBytes: 1<<20 + 1}, "memory": {MaxMemoryMB: 257}, "pids": {MaxPIDs: 65}, "negative": {TimeoutSeconds: -1}} {
		if _, err := v.NarrowedProfile("sh", n); err == nil {
			t.Errorf("%s: a value above the grant was accepted", name)
		}
	}
}

func TestReplayStoreSpendsOneUsePerExecutionAndNeverTwice(t *testing.T) {
	dir := t.TempDir()
	r := ReplayStore{Dir: dir}
	for i := 1; i <= 3; i++ {
		if err := r.Consume("ea-1", fmt.Sprintf("attempt-%d", i), 3); err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
	}
	if err := r.Consume("ea-1", "attempt-4", 3); err != ErrReplay {
		t.Fatalf("the 4th execution of a 3-execution authorization: %v", err)
	}
	// the same attempt never runs twice, also through a fresh handle (restart / other process), and another authorization is independent
	if err := (ReplayStore{Dir: dir}).Consume("ea-1", "attempt-1", 3); err != ErrReplay {
		t.Fatalf("same attempt again: %v", err)
	}
	if err := (ReplayStore{Dir: dir}).Consume("ea-2", "attempt-1", 3); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct{ id, at string }{{"", "a"}, {"../x", "a"}, {"ea-3", ""}, {"ea-3", "../a"}} {
		if err := r.Consume(bad.id, bad.at, 3); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if err := r.Consume("ea-3", "a", 0); err == nil {
		t.Error("no execution budget accepted")
	}
	if err := (ReplayStore{}).Consume("ea-3", "a", 1); err == nil {
		t.Error("no replay dir accepted")
	}
}

func TestConcurrentExecutionsNeverExceedTheBudget(t *testing.T) {
	dir := t.TempDir()
	res := make(chan error, 32)
	for i := 0; i < 32; i++ {
		go func(i int) { res <- (ReplayStore{Dir: dir}).Consume("ea-race", fmt.Sprintf("attempt-%d", i), 5) }(i)
	}
	wins := 0
	for i := 0; i < 32; i++ {
		if err := <-res; err == nil {
			wins++
		} else if err != ErrReplay {
			t.Fatal(err)
		}
	}
	if wins != 5 {
		t.Fatalf("%d executions were granted, want exactly 5", wins)
	}
}
