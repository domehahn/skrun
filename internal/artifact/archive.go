package artifact

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

// Limits bound what skrun reads from a package archive it is only verifying.
const (
	maxArchiveBytes = 100 << 20
	maxFileBytes    = 4 << 20
	maxTotalBytes   = 100 << 20
	maxFiles        = 10_000
)

// FileSHA256 is "sha256:<hex>" of the file: the package digest an execution authorization names (package_digest).
func FileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

type archiveFile struct {
	path string
	data []byte
}

// DigestArchive returns the directory digest (DigestDirectory framing) of what unpacking the .tgz/.tar.gz/.zip would produce, without
// writing anything to disk. It applies the rules skil uses when it computes subject.tree_digest: regular files only; symlinks, hardlinks,
// devices, absolute or escaping paths and case-colliding names are refused; and the single packaging directory is removed when all paths
// share one top-level directory and <dir>/SKILL.md exists. skrun verifies with it that the archive named by an execution authorization
// (package_digest) unpacks to the directory digest the authorization binds.
func DigestArchive(archive string) (string, error) {
	st, err := os.Stat(archive)
	if err != nil {
		return "", err
	}
	if st.Size() > maxArchiveBytes {
		return "", errors.New("archive exceeds the size limit")
	}
	lower := strings.ToLower(archive)
	var files []archiveFile
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		files, err = readTGZ(archive)
	case strings.HasSuffix(lower, ".zip"):
		files, err = readZIP(archive)
	default:
		return "", errors.New("package must be a .tgz, .tar.gz or .zip archive")
	}
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", errors.New("package contains no regular files")
	}
	files = stripPackagingRoot(files)
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	h := sha256.New()
	for _, f := range files {
		_, _ = io.WriteString(h, "path\x00"+f.path+"\x00")
		_, _ = h.Write(f.data)
		_, _ = io.WriteString(h, "\x00end\x00")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func safePath(name string) (string, error) {
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	return clean, nil
}

func stripPackagingRoot(files []archiveFile) []archiveFile {
	prefix, entry := "", false
	for _, f := range files {
		i := strings.IndexByte(f.path, '/')
		if i <= 0 {
			return files
		}
		if prefix == "" {
			prefix = f.path[:i]
		} else if f.path[:i] != prefix {
			return files
		}
		if f.path == prefix+"/SKILL.md" {
			entry = true
		}
	}
	if !entry {
		return files
	}
	out := make([]archiveFile, len(files))
	for i, f := range files {
		out[i] = archiveFile{path: strings.TrimPrefix(f.path, prefix+"/"), data: f.data}
	}
	return out
}

type collector struct {
	files []archiveFile
	seen  map[string]bool
	total int64
}

func (c *collector) add(name string, size int64, r io.Reader) error {
	p, err := safePath(name)
	if err != nil {
		return err
	}
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	if c.seen[strings.ToLower(p)] {
		return fmt.Errorf("duplicate or case-colliding archive path: %s", p)
	}
	c.seen[strings.ToLower(p)] = true
	if size < 0 || size > maxFileBytes {
		return fmt.Errorf("archive member too large: %s", p)
	}
	c.total += size
	if c.total > maxTotalBytes || len(c.files) >= maxFiles {
		return errors.New("archive resource limit exceeded")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxFileBytes+1))
	if err != nil || len(data) > maxFileBytes {
		return fmt.Errorf("read archive member %s failed", p)
	}
	c.files = append(c.files, archiveFile{path: p, data: data})
	return nil
}

func readTGZ(p string) ([]archiveFile, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("invalid gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var c collector
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return c.files, nil
		}
		if err != nil {
			return nil, fmt.Errorf("invalid tar: %w", err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != 0 {
			return nil, fmt.Errorf("non-regular archive member rejected: %s", h.Name)
		}
		if err := c.add(h.Name, h.Size, tr); err != nil {
			return nil, err
		}
	}
}

func readZIP(p string) ([]archiveFile, error) {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return nil, fmt.Errorf("invalid zip: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > maxFiles {
		return nil, errors.New("archive file count limit exceeded")
	}
	var c collector
	for _, e := range zr.File {
		if e.FileInfo().IsDir() {
			continue
		}
		if !e.Mode().IsRegular() {
			return nil, fmt.Errorf("non-regular archive member rejected: %s", e.Name)
		}
		rc, err := e.Open()
		if err != nil {
			return nil, err
		}
		err = c.add(e.Name, int64(e.UncompressedSize64), rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
	}
	return c.files, nil
}
