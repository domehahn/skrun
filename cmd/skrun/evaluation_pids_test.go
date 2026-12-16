package main

import (
	"testing"

	"github.com/domehahn/skrun/internal/evaluation"
)

// The receipt reports the sampled peak size of the process tree: a run that keeps eight children alive for a moment shows at least eight processes (plus
// the shell and the sandbox wrappers); a run that starts nothing shows few.
func TestEvaluationReceiptReportsThePeakNumberOfProcesses(t *testing.T) {
	requireLinuxSandbox(t)
	e := newEvalEnv(t)
	auth := e.write("ea.json", evaluation.PayloadType, e.payload(nil), e.authPriv)
	if err := e.exec(auth, nil, "sh", "-c", "for i in 1 2 3 4 5 6 7 8; do sleep 1 & done; wait"); err != nil {
		t.Fatalf("run: %v", err)
	}
	rc := readReceipt(t, e)
	if rc.ResourceUsage == nil || rc.ResourceUsage.PeakPIDs < 9 {
		t.Fatalf("peak pids of a run with eight children: %+v", rc.ResourceUsage)
	}
}
