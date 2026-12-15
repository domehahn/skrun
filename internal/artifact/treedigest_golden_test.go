package artifact

import (
	"os"
	"path/filepath"
	"testing"
)

// goldenTree is the cross-repo test vector for the tree digest (S-18). skil (internal/artifact/treedigest_test.go) pins the SAME file set and the
// SAME digest; this side produced it with DigestDirectory. If either implementation changes its framing, one of the two vectors fails.
var goldenTree = map[string]string{
	"SKILL.md":       "# skill\n",
	"scripts/run.sh": "#!/bin/sh\necho hi\n",
	"a/b/c.txt":      "deep\n",
	"empty.txt":      "",
	"B.md":           "upper",
	"Ünï.txt":        "unicode name",
	"bin.dat":        "\x00\x01\x02\xff\r\n",
}

// goldenTreeDigest is the digest DigestDirectory produces for goldenTree.
const goldenTreeDigest = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, data := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoldenTreeDigestVector(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, goldenTree)
	got, err := DigestDirectory(d)
	if err != nil {
		t.Fatal(err)
	}
	if got != goldenTreeDigest {
		t.Fatalf("DigestDirectory changed: %s (skil pins %s)", got, goldenTreeDigest)
	}
}
