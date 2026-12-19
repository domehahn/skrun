package gate

import (
	"context"
	"fmt"
	"time"
)

// AbortError is the cause Monitor cancels a run with. Reason is the receipt-v2 abort_reason vocabulary (revoked, quarantined, recheck_failed,
// recheck_unavailable, signal); At is when the run was stopped.
type AbortError struct {
	Reason string
	At     time.Time
	Msg    string
}

func (e *AbortError) Error() string { return e.Msg }

// AbortReason and AbortedAt let the runtime record the abort without importing this package.
func (e *AbortError) AbortReason() string  { return e.Reason }
func (e *AbortError) AbortedAt() time.Time { return e.At }

// statusAbortReason maps a skgate status that stops a run to the receipt vocabulary.
func statusAbortReason(status string) string {
	switch status {
	case "revoked":
		return "revoked"
	case "quarantined":
		return "quarantined"
	}
	return "recheck_failed" // not-allow, policy-superseded (the policy changed since admission: re-evaluate), unknown, anything else skgate answers
}

// Monitor re-checks, every interval, that the run may continue and cancels it otherwise. This closes the window between "consumed" and "finished"
// for long runs: a revocation or quarantine that happens while the run is in flight stops it within one interval (plus the request timeout).
//
// check returns whether the decision is still valid. A definitive "no" cancels at once. Failing to find out (skgate unreachable, answer stale or
// unsigned) is counted; maxFailures consecutive failures cancel too, because a run nobody can vouch for any more must not continue. A status of
// "expired" is not a revocation: the authorization was valid when the run started and its own timeout bounds the run.
func Monitor(ctx context.Context, interval time.Duration, maxFailures int, check func(context.Context) (StatusResult, error), cancel context.CancelCauseFunc) {
	if interval <= 0 {
		return
	}
	if maxFailures < 1 {
		maxFailures = 3
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st, err := check(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			fails++
			if fails >= maxFailures {
				cancel(&AbortError{Reason: "recheck_unavailable", At: time.Now().UTC(), Msg: fmt.Sprintf("run aborted: the decision could not be re-checked %d times in a row: %v", fails, err)})
				return
			}
			continue
		}
		fails = 0
		if !st.Valid && st.Status != "expired" {
			cancel(&AbortError{Reason: statusAbortReason(st.Status), At: time.Now().UTC(), Msg: fmt.Sprintf("run aborted: skgate reports the decision as %q", st.Status)})
			return
		}
	}
}
