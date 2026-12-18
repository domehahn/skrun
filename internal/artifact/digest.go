package artifact

import (
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DigestDirectory computes the tree digest (skillspec docs/tree-digest.md §5.3) of an unpacked directory. The root must be a real directory
// (not a symlink); every entry is examined with lstat; a symlink, device, FIFO or socket anywhere refuses the tree, as do names that are not
// valid UTF-8, contain a control character or a backslash, start with a drive letter, or collide (§4.4); an empty tree is refused (§4.5).
// The packaging-root rule of archives does not apply. Files are opened with O_NOFOLLOW and re-checked with fstat.
func DigestDirectory(root string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	st, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", refuse(RefusalNonRegular, "the tree root %s is not a directory (a symlink root is refused)", root)
	}
	lim := DefaultLimits()
	lim.MaxFileBytes, lim.MaxTotalBytes, lim.MaxEntries = 1<<62, 1<<62, int(^uint(0)>>1) // limits are archive policy; a directory is digested whole
	b := newTreeBuilder(lim)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("path escaped artifact root: %s", rel)
		}
		if err := checkDirEntryName(d.Name(), !strings.Contains(rel, "/")); err != nil {
			return err
		}
		switch t := d.Type(); {
		case t&fs.ModeSymlink != 0:
			return refuse(RefusalNonRegular, "symlink rejected: %s", rel)
		case t.IsDir():
			return b.addDir(rel + "/")
		case !t.IsRegular():
			return refuse(RefusalNonRegular, "non-regular file rejected: %s", rel)
		}
		cleaned, err := b.addFile(rel, 0)
		if err != nil {
			return err
		}
		if cleaned != rel {
			return refuse(RefusalUnsafePath, "unexpected name %q", rel)
		}
		b.files = append(b.files, treeFile{path: rel, src: p})
		return nil
	})
	if err != nil {
		return "", err
	}
	files, err := b.finish(false)
	if err != nil {
		return "", err
	}
	return frame(files, func(f treeFile) (io.ReadCloser, error) {
		fh, err := openNoFollow(f.src)
		if err != nil {
			return nil, refuse(RefusalNonRegular, "open %s: %v", f.path, err)
		}
		if fi, err := fh.Stat(); err != nil || !fi.Mode().IsRegular() {
			_ = fh.Close()
			return nil, refuse(RefusalNonRegular, "%s is no longer a regular file", f.path)
		}
		return fh, nil
	})
}

// checkDirEntryName applies the §4.2/§4.3 name rules to one directory entry name (it cannot contain '/'). The drive-letter rule applies to the
// start of the relative path only, i.e. to top-level entries.
func checkDirEntryName(name string, top bool) error {
	if name == "" || name == "." || name == ".." {
		return refuse(RefusalUnsafePath, "invalid entry name %q", name)
	}
	if !top {
		name = "x/" + name
	}
	_, err := cleanName(name, false)
	return err
}

func ValidateSHA256(v string) error {
	if !strings.HasPrefix(v, "sha256:") {
		return fmt.Errorf("digest must use sha256:<hex>")
	}
	raw := strings.TrimPrefix(v, "sha256:")
	if len(raw) != 64 {
		return fmt.Errorf("sha256 digest must contain 64 hex characters")
	}
	if _, err := hex.DecodeString(raw); err != nil {
		return fmt.Errorf("invalid sha256 digest: %w", err)
	}
	return nil
}

// MaterializeSnapshot creates an immutable read-only snapshot of sourceDir, computes its digest on the snapshot,
// and returns the snapshot directory path and a cleanup function to eliminate TOCTOU race conditions.
func MaterializeSnapshot(sourceDir string) (string, string, func(), error) {
	absSource, err := filepath.Abs(sourceDir)
	if err != nil {
		return "", "", nil, fmt.Errorf("snapshot abs path: %w", err)
	}

	if st, err := os.Lstat(absSource); err != nil {
		return "", "", nil, fmt.Errorf("snapshot source: %w", err)
	} else if !st.IsDir() {
		return "", "", nil, refuse(RefusalNonRegular, "the artifact directory %s is not a directory (a symlink root is refused)", absSource)
	}

	snapshotDir, err := os.MkdirTemp("", "skrun-snapshot-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("create snapshot dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(snapshotDir) }

	err = filepath.WalkDir(absSource, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(absSource, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected in snapshot materialization: %s", rel)
		}

		targetPath := filepath.Join(snapshotDir, rel)

		if d.IsDir() {
			return os.MkdirAll(targetPath, 0o700)
		}

		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular file rejected in snapshot materialization: %s", rel)
		}

		srcFile, err := os.Open(path)
		if err != nil {
			return err
		}
		defer srcFile.Close()

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return err
		}

		dstFile, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
		if err != nil {
			return err
		}
		if _, err := io.Copy(dstFile, srcFile); err != nil {
			_ = dstFile.Close()
			return err
		}
		return dstFile.Close()
	})

	if err != nil {
		cleanup()
		return "", "", nil, fmt.Errorf("materialize snapshot failed: %w", err)
	}

	// Make entire snapshot tree read-only
	_ = filepath.WalkDir(snapshotDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil {
			if d.IsDir() {
				_ = os.Chmod(path, 0o500)
			} else {
				_ = os.Chmod(path, 0o400)
			}
		}
		return nil
	})

	digest, err := DigestDirectory(snapshotDir)
	if err != nil {
		cleanup()
		return "", "", nil, fmt.Errorf("digest snapshot failed: %w", err)
	}

	return snapshotDir, digest, cleanup, nil
}
