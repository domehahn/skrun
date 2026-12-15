package gate

import (
	"context"
	"fmt"
	"time"
)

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
				cancel(fmt.Errorf("run aborted: the decision could not be re-checked %d times in a row: %v", fails, err))
				return
			}
			continue
		}
		fails = 0
		if !st.Valid && st.Status != "expired" {
			cancel(fmt.Errorf("run aborted: skgate reports the decision as %q", st.Status))
			return
		}
	}
}
