package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/evaluation"
)

// The binary skrun resolves must be the pinned one: another file under the pinned name, or a command that is not pinned at all, runs nothing and spends
// nothing (any OS).
func TestEvaluationRefusesAnExecutableTheAuthorizationDoesNotPin(t *testing.T) {
	e := newEvalEnv(t)
	for name, c := range map[string]struct {
		pins []map[string]string
		want string
	}{
		"another file under the pinned name": {[]map[string]string{{"name": "sh", "sha256": "sha256:" + strings.Repeat("a", 64)}}, "pins"},
		"the command is not pinned":          {pinsOf(t, "echo"), "not pinned"},
	} {
		file := e.write("pins.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["capabilities"].(map[string]any)["executables"] = c.pins }), e.authPriv)
		err := e.exec(file, nil, "sh", "-c", "echo SHOULD-NOT-RUN > ran.txt")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.want)
		}
		if e.spent() != 0 {
			t.Errorf("%s: a use was spent although the run was refused", name)
		}
		if _, err := os.Stat(filepath.Join(e.ws, "ran.txt")); err == nil {
			t.Errorf("%s: the command ran", name)
		}
	}
}
