package evaluation

import (
	"strings"
	"testing"
)

// An evaluation may start only the binaries its authorization pins, by name AND by the sha256 of the file skrun resolved (interpreter pinning).
func TestAuthorizationPinsTheExecutables(t *testing.T) {
	f := newFx(t)
	set := func(pins any) map[string]any {
		p := f.payload()
		p["capabilities"].(map[string]any)["executables"] = pins
		return p
	}
	for name, pins := range map[string]any{
		"no pin at all":         []map[string]string{},
		"pin without a digest":  []map[string]string{{"name": "sh", "sha256": "sha256:abc"}},
		"pin with a path":       []map[string]string{{"name": "/bin/sh", "sha256": shPin}},
		"pin without a name":    []map[string]string{{"name": "", "sha256": shPin}},
		"the same name twice":   []map[string]string{{"name": "sh", "sha256": shPin}, {"name": "sh", "sha256": shPin}},
		"parent directory name": []map[string]string{{"name": "..", "sha256": shPin}},
	} {
		if _, err := Verify(f.sign(PayloadType, set(pins)), f.expect()); err == nil || !strings.Contains(err.Error(), "executable") {
			t.Errorf("%s: %v", name, err)
		}
	}
	v, err := Verify(f.sign(PayloadType, f.payload()), f.expect())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CheckExecutable("/usr/bin/sh", shPin); err != nil {
		t.Fatalf("the pinned binary: %v", err)
	}
	if err := v.CheckExecutable("/usr/bin/sh", "sha256:"+strings.Repeat("7", 64)); err == nil || !strings.Contains(err.Error(), "pins") {
		t.Fatalf("another file under the pinned name must be refused: %v", err)
	}
	if err := v.CheckExecutable("/usr/bin/python3", shPin); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Fatalf("an unpinned interpreter must be refused: %v", err)
	}
}
