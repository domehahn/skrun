package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// outputFiles is where `skrun exec --stdout-file/--stderr-file` hands the command's output to the caller (a broker that must show a tool
// result to its agent). The receipt carries only digests of the output (skillspec payload-types §4); the files hold exactly the bytes those
// digests cover, so a verifier binds what it received to the signed receipt by recomputing sha256 over the file. Both paths are checked
// BEFORE the authorization is consumed.
type outputFiles struct{ stdout, stderr string }

func (o outputFiles) requested() bool { return o.stdout != "" || o.stderr != "" }

// prepare refuses a path that exists already (no overwrite, no symlink follow), whose parent is not a directory, or that lies inside the
// workspace or the artifact directory (the sandboxed command can write the workspace and must not be able to pre-place what the caller reads).
func (o outputFiles) prepare(workspace, artifactDir string) error {
	if o.stdout != "" && o.stdout == o.stderr {
		return errors.New("--stdout-file and --stderr-file must differ")
	}
	for _, p := range []struct{ flag, path string }{{"--stdout-file", o.stdout}, {"--stderr-file", o.stderr}} {
		if p.path == "" {
			continue
		}
		if !filepath.IsAbs(p.path) {
			return fmt.Errorf("%s must be an absolute path", p.flag)
		}
		if _, err := os.Lstat(p.path); err == nil || !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s %s: refusing an existing path", p.flag, p.path)
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(p.path))
		if err != nil {
			return fmt.Errorf("%s: %w", p.flag, err)
		}
		if st, err := os.Stat(parent); err != nil || !st.IsDir() {
			return fmt.Errorf("%s: the parent of %s is not a directory", p.flag, p.path)
		}
		for _, root := range []string{workspace, artifactDir} {
			r, err := filepath.EvalSymlinks(root)
			if err != nil {
				return fmt.Errorf("%s: %w", p.flag, err)
			}
			if within(parent, r) {
				return fmt.Errorf("%s %s lies inside %s: the sandboxed command could prepare it", p.flag, p.path, root)
			}
		}
	}
	return nil
}

func within(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

// write creates each requested file exclusively (O_CREATE|O_EXCL fails on any existing entry, a dangling symlink included) with mode 0600 and the exact bytes the receipt digests.
func (o outputFiles) write(stdout, stderr string) error {
	for _, f := range []struct{ path, data string }{{o.stdout, stdout}, {o.stderr, stderr}} {
		if f.path == "" {
			continue
		}
		fh, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("output file: %w", err)
		}
		_, werr := fh.WriteString(f.data)
		if cerr := fh.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fmt.Errorf("output file %s: %w", f.path, werr)
		}
	}
	return nil
}
