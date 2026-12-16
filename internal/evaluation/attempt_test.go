package evaluation

import "testing"

// An attempt id is spent by itself: running the SAME attempt again is refused even though the authorization still has unused executions.
func TestTheSameAttemptNeverRunsTwiceWhileBudgetRemains(t *testing.T) {
	r := ReplayStore{Dir: t.TempDir()}
	if err := r.Consume("ea-9", "attempt-a", 5); err != nil {
		t.Fatal(err)
	}
	if err := r.Consume("ea-9", "attempt-a", 5); err != ErrReplay {
		t.Fatalf("the same attempt again with budget left: %v", err)
	}
	if err := r.Consume("ea-9", "attempt-b", 5); err != nil {
		t.Fatalf("another attempt of the same authorization still has budget: %v", err)
	}
}
