package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/policy"
)

func tgzOf(t *testing.T, dir, name string, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for n, d := range files {
		_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(d))})
		_, _ = tw.Write([]byte(d))
	}
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyPackageArchive(t *testing.T) {
	dir := t.TempDir()
	pkg := tgzOf(t, dir, "p.tgz", map[string]string{"SKILL.md": "# a\n", "run.sh": "echo a\n"})
	tree, err := artifact.DigestArchive(pkg)
	if err != nil {
		t.Fatal(err)
	}
	pd, _ := artifact.FileSHA256(pkg)
	good := policy.AuthorizationPayloadV1{ArtifactDigest: tree, PackageDigest: pd}
	if err := verifyPackageArchive(pkg, good); err != nil {
		t.Fatalf("matching archive: %v", err)
	}
	// without a package digest only the tree is checked
	if err := verifyPackageArchive(pkg, policy.AuthorizationPayloadV1{ArtifactDigest: tree}); err != nil {
		t.Fatalf("tree only: %v", err)
	}

	other := tgzOf(t, dir, "o.tgz", map[string]string{"SKILL.md": "# other\n"})
	otherPD, _ := artifact.FileSHA256(other)
	otherTree, _ := artifact.DigestArchive(other)
	cases := map[string]struct {
		archive string
		authz   policy.AuthorizationPayloadV1
		want    string
	}{
		"another package archive":           {other, good, "authorization is for package"},
		"signed mapping names another tree": {pkg, policy.AuthorizationPayloadV1{ArtifactDigest: otherTree, PackageDigest: pd}, "tree digest"},
		"tree of another package, no pkg":   {other, policy.AuthorizationPayloadV1{ArtifactDigest: tree}, "tree digest"},
		"archive digest of another package": {pkg, policy.AuthorizationPayloadV1{ArtifactDigest: tree, PackageDigest: otherPD}, "authorization is for package"},
		"not an archive":                    {filepath.Join(dir, "x.txt"), good, "--package"},
	}
	for name, c := range cases {
		if err := verifyPackageArchive(c.archive, c.authz); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
}
