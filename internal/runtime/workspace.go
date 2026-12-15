package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/domehahn/skrun/internal/receipt"
)

type wsEntry struct {
	sha  string
	link string
	isLn bool
}

// snapshotWorkspace records every regular file (by sha256) and symlink (by target, never followed) below dir.
func snapshotWorkspace(dir string) (map[string]wsEntry, error) {
	m := map[string]wsEntry{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			m[filepath.ToSlash(rel)] = wsEntry{link: t, isLn: true}
		case d.Type().IsRegular():
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			h := sha256.New()
			_, cerr := io.Copy(h, f)
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
			m[filepath.ToSlash(rel)] = wsEntry{sha: "sha256:" + hex.EncodeToString(h.Sum(nil))}
		}
		return nil
	})
	return m, err
}

// diffWorkspace lists what changed between two snapshots, sorted by path. This is what the process actually did, observed outside the sandbox.
func diffWorkspace(before, after map[string]wsEntry) []receipt.ObservedWrite {
	var out []receipt.ObservedWrite
	for p, a := range after {
		b, ok := before[p]
		switch {
		case !ok:
			out = append(out, receipt.ObservedWrite{Path: p, Op: "created", SHA256: a.sha, Link: a.isLn})
		case a != b:
			out = append(out, receipt.ObservedWrite{Path: p, Op: "modified", SHA256: a.sha, Link: a.isLn})
		}
	}
	for p, b := range before {
		if _, ok := after[p]; !ok {
			out = append(out, receipt.ObservedWrite{Path: p, Op: "deleted", Link: b.isLn})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
