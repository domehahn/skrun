package runtime

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/domehahn/skrun/internal/policy"
)

func TestPrlimitArgs(t *testing.T) {
	if PrlimitArgs(nil) != nil || PrlimitArgs(&policy.ResourceLimits{}) != nil {
		t.Fatal("no limits must yield no wrapper")
	}
	got := PrlimitArgs(&policy.ResourceLimits{MaxMemoryMB: 128, MaxPIDs: 32, MaxFDs: 64, MaxCPUSeconds: 7, MaxCPUs: 2})
	want := []string{"--as=134217728", "--nproc=32", "--nofile=64", "--cpu=7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// none of bubblewrap's (non-existent) --rlimit-* options may ever be produced
	for _, a := range got {
		if len(a) > 8 && a[:8] == "--rlimit" {
			t.Fatalf("bubblewrap does not know %s", a)
		}
	}
}

func TestWorkspaceDiffObservesWhatChanged(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("keep.txt", "same")
	write("edit.txt", "before")
	write("gone.txt", "bye")
	before, err := snapshotWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	write("edit.txt", "after")
	write("sub/new.txt", "hello")
	_ = os.Remove(filepath.Join(dir, "gone.txt"))
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "lnk")); err != nil {
		t.Skip("symlinks unsupported")
	}
	after, err := snapshotWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := diffWorkspace(before, after)
	ops := map[string]string{}
	for _, w := range got {
		ops[w.Path] = w.Op
		if w.Path == "lnk" && !w.Link {
			t.Error("a symlink must be recorded as a link, never followed")
		}
		if (w.Op == "created" || w.Op == "modified") && !w.Link && w.SHA256 == "" {
			t.Errorf("%s has no digest", w.Path)
		}
	}
	want := map[string]string{"edit.txt": "modified", "gone.txt": "deleted", "sub/new.txt": "created", "lnk": "created"}
	if !reflect.DeepEqual(ops, want) {
		t.Fatalf("observed %v, want %v", ops, want)
	}
	if len(diffWorkspace(after, after)) != 0 {
		t.Fatal("no change must yield no observed writes")
	}
}
