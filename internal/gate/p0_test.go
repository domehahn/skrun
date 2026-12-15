package gate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/policy"
)

// With a skil tree digest, skrun binds the directory (artifact_digest = tree digest) but skgate keys consumption, revocation and status by the
// package digest: the client must speak that digest to skgate.
func TestConsumeAndStatusUseTheAdmissionDigestWhenThereIsAPackageDigest(t *testing.T) {
	k := newKey(t)
	pkg := "sha256:" + strings.Repeat("d", 64)
	a := authz
	a.PackageDigest = pkg // authz.ArtifactDigest stays the tree digest (dig)

	var sent map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&sent)
		_ = json.NewEncoder(w).Encode(map[string]any{"signed_consumption": signEnv(k, policy.ConsumptionPayloadType,
			consumptionPayload(k, sent["attempt_id"], func(p map[string]any) { p["artifact_digest"] = pkg }))})
	}))
	defer srv.Close()
	if _, err := client(srv.URL, k).Consume(context.Background(), a, "attempt-0000000000000001"); err != nil {
		t.Fatal(err)
	}
	if sent["artifact_digest"] != pkg {
		t.Fatalf("consume must name the admitted (package) digest, sent %q", sent["artifact_digest"])
	}
	// a proof about the tree digest (or any other digest) is not a proof about the admitted package
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		_ = json.NewEncoder(w).Encode(map[string]any{"signed_consumption": signEnv(k, policy.ConsumptionPayloadType, consumptionPayload(k, b["attempt_id"], nil))}) // artifact_digest = dig
	}))
	defer bad.Close()
	if _, err := client(bad.URL, k).Consume(context.Background(), a, "attempt-0000000000000001"); err == nil {
		t.Fatal("a consumption proof for another digest was accepted")
	}
}
