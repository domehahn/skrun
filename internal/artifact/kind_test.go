package artifact

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func kindDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDeclaredKind(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"no manifest is a skill":       {map[string]string{"SKILL.md": "# s\n"}, KindSkill},
		"manifest without kind":        {map[string]string{"skill.yaml": "name: a\nversion: 1.0.0\n"}, KindSkill},
		"explicit skill":               {map[string]string{"skill.yaml": "name: a\nkind: skill\n"}, KindSkill},
		"hook":                         {map[string]string{"skill.yaml": "---\nname: a\nkind: hook\nhook:\n  events: [task.created]\n"}, KindHook},
		"hook in skill.yml":            {map[string]string{"skill.yml": "kind: hook # the kind\n"}, KindHook},
		"quoted":                       {map[string]string{"skill.yaml": "\"kind\": 'hook'\r\nname: a\r\n"}, KindHook},
		"nested kind is not top level": {map[string]string{"skill.yaml": "name: a\nmetadata:\n  kind: hook\ndescription: |\n  kind: hook\n"}, KindSkill},
	} {
		got, err := DeclaredKind(kindDir(t, c.files))
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", name, got, err, c.want)
		}
	}
}

// Every document in which a YAML parser could read another kind than the line reader is refused, never defaulted to skill.
func TestDeclaredKindFailsClosed(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"unknown kind":        {map[string]string{"skill.yaml": "kind: plugin\n"}, "unknown kind"},
		"upper case":          {map[string]string{"skill.yaml": "kind: Hook\n"}, "plain kind name"},
		"empty kind":          {map[string]string{"skill.yaml": "kind:\nname: a\n"}, "no value"},
		"kind twice":          {map[string]string{"skill.yaml": "kind: skill\nname: a\nkind: hook\n"}, "declared twice"},
		"plain and quoted":    {map[string]string{"skill.yaml": "kind: skill\n\"kind\": hook\n"}, "declared twice"},
		"flow root":           {map[string]string{"skill.yaml": "{name: a, kind: hook}\n"}, "block-style"},
		"merge key":           {map[string]string{"skill.yaml": "base: &b\n  kind: hook\n<<: *b\n"}, "merge keys"},
		"anchored root":       {map[string]string{"skill.yaml": "&r\nkind: skill\n"}, "block-style"},
		"tagged root":         {map[string]string{"skill.yaml": "!!map\nkind: skill\n"}, "block-style"},
		"complex key":         {map[string]string{"skill.yaml": "? kind\n: hook\n"}, "block-style"},
		"escaped quoted key":  {map[string]string{"skill.yaml": "\"k\\u0069nd\": hook\n"}, "escapes"},
		"second document":     {map[string]string{"skill.yaml": "kind: skill\n---\nkind: hook\n"}, "single YAML document"},
		"document end":        {map[string]string{"skill.yaml": "kind: skill\n...\n"}, "document end"},
		"directive":           {map[string]string{"skill.yaml": "%YAML 1.2\n---\nkind: hook\n"}, "directives"},
		"anchor value":        {map[string]string{"skill.yaml": "kind: &k hook\n"}, "plain kind name"},
		"block scalar value":  {map[string]string{"skill.yaml": "kind: |\n  hook\n"}, "plain kind name"},
		"two manifests":       {map[string]string{"skill.yaml": "kind: skill\n", "skill.yml": "kind: hook\n"}, "both"},
		"bare CR":             {map[string]string{"skill.yaml": "name: a\rkind: hook\n"}, "carriage return"},
		"NUL":                 {map[string]string{"skill.yaml": "name: a\x00\nkind: hook\n"}, "NUL"},
		"key without mapping": {map[string]string{"skill.yaml": "kind\n"}, "key: value"},
	} {
		got, err := DeclaredKind(kindDir(t, c.files))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %q, %v; want error containing %q", name, got, err, c.want)
		}
	}
}

func TestDeclaredKindRefusesSymlinkedManifest(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere.yaml")
	_ = os.WriteFile(target, []byte("kind: skill\n"), 0o644)
	if err := os.Symlink(target, filepath.Join(dir, "skill.yaml")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := DeclaredKind(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("a symlinked manifest was read: %v", err)
	}
}
