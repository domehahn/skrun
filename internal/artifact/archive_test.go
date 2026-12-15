package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func tgz(t *testing.T, dir, name, prefix string, files map[string]string, extra func(*tar.Writer)) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for rel, data := range files {
		p := rel
		if prefix != "" {
			p = prefix + "/" + rel
		}
		if err := tw.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(data))
	}
	if extra != nil {
		extra(tw)
	}
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The archive unpacks to the directory digest skil attested (the golden vector is shared with skil's treedigest_test.go).
func TestDigestArchiveReproducesTheGoldenTreeDigest(t *testing.T) {
	dir := t.TempDir()
	for name, p := range map[string]string{
		"flat":                   tgz(t, dir, "flat.tgz", "", goldenTree, nil),
		"packaging root removed": tgz(t, dir, "rooted.tgz", "my-skill", goldenTree, nil),
	} {
		got, err := DigestArchive(p)
		if err != nil || got != goldenTreeDigest {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for rel, data := range goldenTree {
		w, _ := zw.Create("pkg/" + rel)
		_, _ = w.Write([]byte(data))
	}
	_ = zw.Close()
	zp := filepath.Join(dir, "p.zip")
	_ = os.WriteFile(zp, buf.Bytes(), 0o644)
	if got, err := DigestArchive(zp); err != nil || got != goldenTreeDigest {
		t.Errorf("zip: %s %v", got, err)
	}
	// and it agrees with DigestDirectory over a directory holding the same files
	d := t.TempDir()
	writeTree(t, d, goldenTree)
	if dd, _ := DigestDirectory(d); dd != goldenTreeDigest {
		t.Fatal("directory digest drifted")
	}
}

func TestDigestArchiveDetectsOtherPackagesAndEdits(t *testing.T) {
	dir := t.TempDir()
	edited := map[string]string{}
	for k, v := range goldenTree {
		edited[k] = v
	}
	edited["scripts/run.sh"] = "#!/bin/sh\necho pwned\n"
	if got, err := DigestArchive(tgz(t, dir, "e.tgz", "", edited, nil)); err != nil || got == goldenTreeDigest {
		t.Fatalf("edited archive kept the digest: %s %v", got, err)
	}
	added := map[string]string{"extra": "x"}
	for k, v := range goldenTree {
		added[k] = v
	}
	if got, err := DigestArchive(tgz(t, dir, "a.tgz", "", added, nil)); err != nil || got == goldenTreeDigest {
		t.Fatalf("archive with an extra file kept the digest: %s %v", got, err)
	}
}

func TestDigestArchiveRefusesUnsafeMembers(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]func(*tar.Writer){
		"symlink": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
		},
		"hardlink": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "hl", Typeflag: tar.TypeLink, Linkname: "SKILL.md"})
		},
		"device": func(tw *tar.Writer) { _ = tw.WriteHeader(&tar.Header{Name: "dev", Typeflag: tar.TypeChar}) },
		"dotdot": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "../evil", Typeflag: tar.TypeReg, Size: 1})
			_, _ = tw.Write([]byte("x"))
		},
		"absolute": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "/etc/evil", Typeflag: tar.TypeReg, Size: 1})
			_, _ = tw.Write([]byte("x"))
		},
		"collision": func(tw *tar.Writer) {
			_ = tw.WriteHeader(&tar.Header{Name: "skill.MD", Typeflag: tar.TypeReg, Size: 1})
			_, _ = tw.Write([]byte("x"))
		},
	}
	for name, extra := range cases {
		if _, err := DigestArchive(tgz(t, dir, "u.tgz", "", map[string]string{"SKILL.md": "x"}, extra)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := DigestArchive(filepath.Join(dir, "nope.txt")); err == nil {
		t.Error("missing/non-archive accepted")
	}
}

func TestFileSHA256(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(p, []byte("abc"), 0o600)
	got, err := FileSHA256(p)
	if err != nil || got != "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("%s %v", got, err)
	}
}
