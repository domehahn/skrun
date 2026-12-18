package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// This file implements the normative skill tree digest, skillspec docs/tree-digest.md (spec_version 1), for every input form skrun reads:
// .tgz/.tar.gz and .zip archives (DigestArchive) and an unpacked directory (DigestDirectory). The vectors of skillspec vectors/tree-digest.json are
// vendored in testdata and run by treedigest_conformance_test.go. Where this code and the spec disagree, the spec wins.

// Refusal codes (docs/tree-digest.md §7). The code is informative; conformance only requires the refusal.
const (
	RefusalInvalidArchive       = "invalid_archive"
	RefusalUnsupportedFormat    = "unsupported_format"
	RefusalNonRegular           = "non_regular"
	RefusalUnsafePath           = "unsafe_path"
	RefusalInvalidNameEncoding  = "invalid_name_encoding"
	RefusalCollision            = "collision"
	RefusalFileDirConflict      = "file_dir_conflict"
	RefusalEmptyTree            = "empty_tree"
	RefusalLimitExceeded        = "limit_exceeded"
	RefusalPaxGlobalHeader      = "pax_global_header"
	RefusalZipNameMismatch      = "zip_name_mismatch"
	RefusalZipEncrypted         = "zip_encrypted"
	RefusalZipUnsupportedMethod = "zip_unsupported_method"
)

// RefusalError is a refused input. Code is one of the Refusal* constants.
type RefusalError struct {
	Code   string
	Detail string
}

func (e *RefusalError) Error() string { return "tree digest refused (" + e.Code + "): " + e.Detail }

func refuse(code, format string, args ...any) error {
	return &RefusalError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// RefusalCode returns the refusal code of err, or "" when err is not a refusal.
func RefusalCode(err error) string {
	var re *RefusalError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

// Limits are policy, not part of the algorithm (§6): exceeding one refuses the input, it never truncates it.
type Limits struct {
	MaxArchiveBytes int64 // compressed archive size
	MaxFileBytes    int64 // one regular file
	MaxTotalBytes   int64 // sum of regular file sizes
	MaxEntries      int   // every file AND directory member (tar x/L metadata headers are not counted)
	MaxHeaderBytes  int64 // one pax extended header or GNU long name (Go's archive/tar enforces 1 MiB itself)
}

// DefaultLimits are the skil/skrun defaults of §6.
func DefaultLimits() Limits {
	return Limits{MaxArchiveBytes: 100 << 20, MaxFileBytes: 4 << 20, MaxTotalBytes: 100 << 20, MaxEntries: 10_000, MaxHeaderBytes: 1 << 20}
}

// cleanName validates and cleans one member name (§4.2, §4.3). For a directory member that names the root it returns "" and no error.
func cleanName(name string, isDir bool) (string, error) {
	if !utf8.ValidString(name) {
		return "", refuse(RefusalInvalidNameEncoding, "member name is not valid UTF-8: %q", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return "", refuse(RefusalUnsafePath, "member name contains a control character: %q", name)
		}
	}
	if strings.ContainsRune(name, '\\') {
		return "", refuse(RefusalUnsafePath, "member name contains a backslash: %q", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", refuse(RefusalUnsafePath, "absolute member name: %q", name)
	}
	if hasDriveLetter(name) {
		return "", refuse(RefusalUnsafePath, "member name starts with a drive letter: %q", name)
	}
	if !isDir && strings.HasSuffix(name, "/") {
		return "", refuse(RefusalUnsafePath, "regular member name ends in '/': %q", name)
	}
	var segs []string
	for _, s := range strings.Split(name, "/") {
		switch s {
		case "", ".":
			continue
		case "..":
			return "", refuse(RefusalUnsafePath, "member name has a '..' segment: %q", name)
		}
		segs = append(segs, s)
	}
	if len(segs) == 0 {
		if isDir {
			return "", nil
		}
		return "", refuse(RefusalUnsafePath, "regular member has an empty name: %q", name)
	}
	return strings.Join(segs, "/"), nil
}

func hasDriveLetter(name string) bool {
	if len(name) < 2 || name[1] != ':' {
		return false
	}
	c := name[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// collisionKey is simple_lowercase(NFC(path)) (§4.4). Go's strings.ToLower applies the simple lowercase mapping (U+0130 -> 'i').
func collisionKey(p string) string { return strings.ToLower(norm.NFC.String(p)) }

type treeFile struct {
	path string
	data []byte // archive forms: the bytes
	src  string // directory form: the file to read
}

// treeBuilder collects the members of one input and applies §4.1-§4.6.
type treeBuilder struct {
	lim      Limits
	files    []treeFile
	fileKeys map[string]string // collision key -> cleaned path
	dirKeys  map[string]string // collision keys of directory members and of every proper ancestor of a file -> a path for the message
	entries  int
	total    int64
}

func newTreeBuilder(lim Limits) *treeBuilder {
	return &treeBuilder{lim: lim, fileKeys: map[string]string{}, dirKeys: map[string]string{}}
}

func (b *treeBuilder) countEntry() error {
	b.entries++
	if b.entries > b.lim.MaxEntries {
		return refuse(RefusalLimitExceeded, "more than %d members", b.lim.MaxEntries)
	}
	return nil
}

// addDir records a directory member: validated, then ignored except for the file/directory conflict check.
func (b *treeBuilder) addDir(name string) error {
	if err := b.countEntry(); err != nil {
		return err
	}
	p, err := cleanName(name, true)
	if err != nil || p == "" {
		return err
	}
	b.dirKeys[collisionKey(p)] = p
	return nil
}

// addFile validates a regular member name and its declared size and reserves its place in the tree. The caller supplies the bytes afterwards.
func (b *treeBuilder) addFile(name string, size int64) (string, error) {
	if err := b.countEntry(); err != nil {
		return "", err
	}
	p, err := cleanName(name, false)
	if err != nil {
		return "", err
	}
	key := collisionKey(p)
	if prev, ok := b.fileKeys[key]; ok {
		return "", refuse(RefusalCollision, "%q and %q collide", prev, p)
	}
	b.fileKeys[key] = p
	segs := strings.Split(key, "/") // NFC and the lowercase mapping never cross a '/', so the key's prefixes are the prefixes' keys
	pathSegs := strings.Split(p, "/")
	for i := 1; i < len(segs); i++ {
		k := strings.Join(segs[:i], "/")
		if _, ok := b.dirKeys[k]; !ok {
			b.dirKeys[k] = strings.Join(pathSegs[:min(i, len(pathSegs))], "/")
		}
	}
	if size < 0 {
		return "", refuse(RefusalInvalidArchive, "member %q has a negative size", p)
	}
	if size > b.lim.MaxFileBytes {
		return "", refuse(RefusalLimitExceeded, "member %q is larger than %d bytes", p, b.lim.MaxFileBytes)
	}
	b.total += size
	if b.total > b.lim.MaxTotalBytes {
		return "", refuse(RefusalLimitExceeded, "regular files exceed %d bytes in total", b.lim.MaxTotalBytes)
	}
	return p, nil
}

// readMember reads exactly size bytes of a member (bounded by the file limit).
func (b *treeBuilder) readMember(p string, size int64, r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, b.lim.MaxFileBytes+1))
	if err != nil {
		return nil, refuse(RefusalInvalidArchive, "reading member %q: %v", p, err)
	}
	if int64(len(data)) > b.lim.MaxFileBytes {
		return nil, refuse(RefusalLimitExceeded, "member %q is larger than %d bytes", p, b.lim.MaxFileBytes)
	}
	if int64(len(data)) != size {
		return nil, refuse(RefusalInvalidArchive, "member %q has %d bytes, its header declares %d", p, len(data), size)
	}
	return data, nil
}

// finish applies the conflict and empty-tree checks and, for archives, removes the packaging root (§4.6).
func (b *treeBuilder) finish(stripRoot bool) ([]treeFile, error) {
	for key, p := range b.fileKeys {
		if d, ok := b.dirKeys[key]; ok {
			return nil, refuse(RefusalFileDirConflict, "%q is a file and %q is a directory", p, d)
		}
	}
	if len(b.files) == 0 {
		return nil, refuse(RefusalEmptyTree, "the tree has no regular file")
	}
	files := b.files
	if stripRoot {
		files = stripPackagingRoot(files)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path }) // Go string order is bytewise UTF-8 order
	return files, nil
}

// stripPackagingRoot removes P/ when every path is P/..., and P/SKILL.md (exact case) exists. Once.
func stripPackagingRoot(files []treeFile) []treeFile {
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
	out := make([]treeFile, len(files))
	for i, f := range files {
		out[i] = treeFile{path: strings.TrimPrefix(f.path, prefix+"/"), data: f.data, src: f.src}
	}
	return out
}

// frame hashes the sorted files with the §2 framing. open supplies the bytes of a directory-form file.
func frame(files []treeFile, open func(treeFile) (io.ReadCloser, error)) (string, error) {
	h := sha256.New()
	for _, f := range files {
		_, _ = io.WriteString(h, "path\x00"+f.path+"\x00")
		if f.src == "" {
			_, _ = h.Write(f.data)
		} else {
			rc, err := open(f)
			if err != nil {
				return "", err
			}
			_, err = io.Copy(h, rc)
			cerr := rc.Close()
			if err != nil {
				return "", err
			}
			if cerr != nil {
				return "", cerr
			}
		}
		_, _ = io.WriteString(h, "\x00end\x00")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
