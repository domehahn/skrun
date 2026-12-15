package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
)

var pinSHA = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ExecutablePin binds one authorized command (a basename from the authorization's commands) to the binary skrun must execute: the resolved
// absolute path (symlinks evaluated) and, when present, the sha256 of that binary. It is part of the SIGNED execution authorization.
type ExecutablePin struct {
	Command string `json:"command"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
}

// ResolveCommand is what skrun will execute for command: exec.LookPath, made absolute, with symlinks evaluated.
func ResolveCommand(command string) (string, error) {
	p, err := exec.LookPath(command)
	if err != nil {
		return "", err
	}
	if p, err = filepath.Abs(p); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// Check resolves command like the runtime does and returns the resolved path only if it is exactly the pinned path and, when a digest is
// pinned, the binary has that digest. Anything else (another PATH hit, a replaced binary, an unreadable file) is an error: the run is refused.
func (p ExecutablePin) Check(command string) (string, error) {
	resolved, err := ResolveCommand(command)
	if err != nil {
		return "", fmt.Errorf("executable %q cannot be resolved: %w", command, err)
	}
	if resolved != p.Path {
		return "", fmt.Errorf("executable %q resolves to %s but the execution authorization pins %s", command, resolved, p.Path)
	}
	if p.SHA256 != "" {
		f, err := os.Open(resolved)
		if err != nil {
			return "", fmt.Errorf("pinned executable %s: %w", resolved, err)
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return "", fmt.Errorf("pinned executable %s: %w", resolved, err)
		}
		if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != p.SHA256 {
			return "", fmt.Errorf("executable %s has digest %s but the execution authorization pins %s", resolved, got, p.SHA256)
		}
	}
	return resolved, nil
}

func (p ExecutablePin) validate(commands []string) error {
	known := false
	for _, c := range commands {
		if c == p.Command {
			known = true
		}
	}
	switch {
	case !known:
		return fmt.Errorf("executable pin names command %q, which is not authorized", p.Command)
	case !filepath.IsAbs(p.Path) || filepath.Clean(p.Path) != p.Path:
		return fmt.Errorf("executable pin for %q: path %q must be absolute and clean", p.Command, p.Path)
	case p.SHA256 != "" && !pinSHA.MatchString(p.SHA256):
		return fmt.Errorf("executable pin for %q: sha256 must be sha256:<64 hex>", p.Command)
	}
	return nil
}

// PinFor returns the pin for the basename of command, if the authorization has one.
func (a AuthorizationPayloadV1) PinFor(command string) (ExecutablePin, bool) {
	base := filepath.Base(command)
	for _, p := range a.Executables {
		if p.Command == base {
			return p, true
		}
	}
	return ExecutablePin{}, false
}

// AdmissionDigest is the digest skgate keys consumption, revocation and status by: the package (archive) digest when the authorization maps it
// to a tree digest, else the artifact digest itself. ArtifactDigest is what skrun binds (the directory it runs).
func (a AuthorizationPayloadV1) AdmissionDigest() string {
	if a.PackageDigest != "" {
		return a.PackageDigest
	}
	return a.ArtifactDigest
}
