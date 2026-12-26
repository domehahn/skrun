package artifact

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Artifact kinds a package directory can declare (skillspec docs/artifact-kinds.md): skill.yaml `kind: skill` (the default when the member or
// the file is absent) or `kind: hook`.
const (
	KindSkill = "skill"
	KindHook  = "hook"

	maxSkillYAMLBytes = 1 << 20
)

// DeclaredKind returns the artifact kind the package in dir declares in its skill.yaml (or skill.yml). It is a second, independent check next to
// the kind skgate signed into the execution authorization (which comes from the signed scan evidence): the directory about to run must be of the
// kind the authorization was issued for.
//
// skrun has no YAML parser on purpose. This reader understands exactly the block-style top-level mapping skpm and skil accept, and REFUSES every
// document in which a full YAML parser could see another `kind` than this reader does: two manifest files, a symlink, a flow-style or tagged or
// anchored root, a second document, a merge key or complex key at the top level, an escaped quoted key, a repeated `kind`, or a value that is
// not exactly skill or hook. No manifest means a skill (a hook is explicit-only).
func DeclaredKind(dir string) (string, error) {
	var found string
	for _, name := range []string{"skill.yaml", "skill.yml"} {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("artifact kind: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("artifact kind: %s is not a regular file", name)
		}
		if fi.Size() > maxSkillYAMLBytes {
			return "", fmt.Errorf("artifact kind: %s is too large", name)
		}
		if found != "" {
			return "", errors.New("artifact kind: the package has both skill.yaml and skill.yml")
		}
		found = p
	}
	if found == "" {
		return KindSkill, nil
	}
	data, err := os.ReadFile(found)
	if err != nil {
		return "", fmt.Errorf("artifact kind: %w", err)
	}
	kind, err := kindOfManifest(string(data))
	if err != nil {
		return "", fmt.Errorf("artifact kind: %s: %w", filepath.Base(found), err)
	}
	return kind, nil
}

func kindOfManifest(doc string) (string, error) {
	doc = strings.TrimPrefix(doc, "\uFEFF")
	if strings.ContainsRune(doc, 0) {
		return "", errors.New("NUL byte in the manifest")
	}
	kind, seenKind, content := KindSkill, false, false
	for n, line := range strings.Split(strings.ReplaceAll(doc, "\r\n", "\n"), "\n") {
		if strings.ContainsRune(line, '\r') {
			return "", fmt.Errorf("line %d: bare carriage return", n+1)
		}
		trimmed := strings.TrimRight(line, " \t")
		if trimmed == "" || strings.HasPrefix(strings.TrimLeft(trimmed, " "), "#") {
			continue
		}
		if trimmed == "---" || strings.HasPrefix(trimmed, "--- ") {
			if content || trimmed != "---" {
				return "", fmt.Errorf("line %d: only a single YAML document with a plain `---` start is accepted", n+1)
			}
			content = true // a second `---` is a second document
			continue
		}
		if trimmed == "..." || strings.HasPrefix(trimmed, "... ") {
			return "", fmt.Errorf("line %d: document end marker is not accepted", n+1)
		}
		if strings.HasPrefix(trimmed, "%") {
			return "", fmt.Errorf("line %d: YAML directives are not accepted", n+1)
		}
		content = true
		if line[0] == ' ' || line[0] == '\t' {
			continue // nested content: never a top-level member
		}
		switch line[0] {
		case '{', '[', '&', '!', '*', '?', '|', '>', '-', '@', '`', ',', ']', '}':
			return "", fmt.Errorf("line %d: the manifest must be a block-style mapping without tags, anchors or complex keys at the top level", n+1)
		}
		key, rest, err := topLevelKey(trimmed)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", n+1, err)
		}
		if key == "<<" {
			return "", fmt.Errorf("line %d: merge keys are not accepted at the top level", n+1)
		}
		if key != "kind" {
			continue
		}
		if seenKind {
			return "", fmt.Errorf("line %d: kind is declared twice", n+1)
		}
		seenKind = true
		v, err := scalarValue(rest)
		if err != nil {
			return "", fmt.Errorf("line %d: kind: %w", n+1, err)
		}
		if v != KindSkill && v != KindHook {
			return "", fmt.Errorf("line %d: unknown kind %q (want %s or %s)", n+1, v, KindSkill, KindHook)
		}
		kind = v
	}
	return kind, nil
}

// topLevelKey splits `key: rest` of a top-level line. A quoted key must not contain escapes or quotes (a YAML parser could decode it to `kind`).
func topLevelKey(line string) (key, rest string, err error) {
	if q := line[0]; q == '"' || q == '\'' {
		end := strings.IndexByte(line[1:], q)
		if end < 0 {
			return "", "", errors.New("unterminated quoted key")
		}
		key = line[1 : 1+end]
		if strings.ContainsAny(key, `\"'`) {
			return "", "", errors.New("escapes in a quoted top-level key are not accepted")
		}
		after := strings.TrimLeft(line[2+end:], " \t")
		if !strings.HasPrefix(after, ":") {
			return "", "", errors.New("a top-level line is not a `key: value` member")
		}
		return key, after[1:], nil
	}
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return "", "", errors.New("a top-level line is not a `key: value` member")
	}
	if i+1 < len(line) && line[i+1] != ' ' && line[i+1] != '\t' {
		return "", "", errors.New("a top-level key must be followed by `: `")
	}
	key = strings.TrimRight(line[:i], " \t")
	if strings.ContainsAny(key, " \t\"'\\") {
		return "", "", errors.New("unsupported characters in a top-level key")
	}
	return key, line[i+1:], nil
}

// scalarValue is the plain or simply quoted scalar after `kind:`. Anything else (empty, block scalar, anchor, tag, alias, flow, escape) is refused.
func scalarValue(rest string) (string, error) {
	v := strings.TrimSpace(rest)
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if v == "" {
		return "", errors.New("no value")
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z') {
			return "", fmt.Errorf("value %q is not a plain kind name", v)
		}
	}
	return v, nil
}
