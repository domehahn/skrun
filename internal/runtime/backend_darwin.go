//go:build darwin

package runtime

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type seatbeltBackend struct {
	path string
}

func (s seatbeltBackend) Name() string { return "darwin-seatbelt" }
func (s seatbeltBackend) Secure() bool { return true }

func secureBackend() (Backend, error) {
	p, err := exec.LookPath("sandbox-exec")
	if err != nil {
		p = "/usr/bin/sandbox-exec"
		if _, err := os.Stat(p); err != nil {
			return nil, fmt.Errorf("macOS production mode requires sandbox-exec: %w", err)
		}
	}
	return seatbeltBackend{path: p}, nil
}

func (s seatbeltBackend) Run(ctx context.Context, req Request, stdout, stderr io.Writer) error {
	artifact, err := cleanAbs(req.ArtifactDir)
	if err != nil {
		return err
	}
	workspace, err := cleanAbs(req.Workspace)
	if err != nil {
		return err
	}
	cmdAbs, err := cleanAbs(req.Command)
	if err != nil {
		return err
	}
	// Seatbelt matches resolved paths: /var/folders/... is /private/var/folders/... and a rule for the symlinked spelling grants nothing.
	for _, p := range []*string{&artifact, &workspace, &cmdAbs} {
		if *p, err = filepath.EvalSymlinks(*p); err != nil {
			return err
		}
	}

	profileStr := seatbeltProfile(req, artifact, workspace, cmdAbs)

	args := []string{"-p", profileStr, cmdAbs}
	args = append(args, req.Args...)

	cmd := exec.CommandContext(ctx, s.path, args...)
	cmd.Dir = workspace
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = filteredEnvTmp(req.Policy, req.TempDir)
	senv, err := writeSecretFiles(req)
	if err != nil {
		return err
	}
	cmd.Env = append(cmd.Env, senv...)

	return cmd.Run()
}

// seatbeltReadTrees are the system trees a process needs to start and link: dyld, the shared libraries and frameworks (/System, /usr/lib), the
// system binaries, and shared data such as locale and terminfo (/usr/share). Nothing under /Users, /Library, /private (var, db, etc, tmp), /Volumes
// or /opt is readable unless it is the artifact, the workspace, the per-run private temp directory, or the executable itself.
var seatbeltReadTrees = []string{"/usr/lib", "/usr/share", "/System", "/bin", "/sbin", "/usr/bin", "/usr/sbin"}

// seatbeltProfile is the minimal Seatbelt profile for one run:
//
//	exec    only the resolved command
//	read    "/" itself (path resolution: dyld aborts without it), the system trees above, the executable file, the artifact snapshot, the workspace
//	write   the per-run private temp directory (created 0700 by skrun, removed afterwards); the workspace only when the policy allows it;
//	        /dev/null, /dev/zero, /dev/random, /dev/urandom
//	network denied unless the policy allows it
//
// There is no write access to /tmp or /private/tmp, and no read access to /private/var or /Library.
func seatbeltProfile(req Request, artifact, workspace, cmdAbs string) string {
	var sb strings.Builder
	sb.WriteString("(version 1)\n(deny default)\n")
	sb.WriteString("(allow process-fork)\n")
	sb.WriteString(fmt.Sprintf("(allow process-exec (literal %q))\n", cmdAbs))
	sb.WriteString("(allow sysctl-read)\n")
	sb.WriteString("(allow file-read* (literal \"/\"))\n")
	for _, sysPath := range seatbeltReadTrees {
		if _, err := os.Stat(sysPath); err == nil {
			sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", sysPath))
		}
	}
	sb.WriteString(fmt.Sprintf("(allow file-read* (literal %q))\n", cmdAbs))
	sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", artifact))
	sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", workspace))
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"} {
		sb.WriteString(fmt.Sprintf("(allow file-read* file-write* (literal %q))\n", dev))
	}
	if req.TempDir != "" {
		sb.WriteString(fmt.Sprintf("(allow file-read* file-write* (subpath %q))\n", req.TempDir))
	}
	if req.Policy.AllowWorkspaceWrite {
		sb.WriteString(fmt.Sprintf("(allow file-write* (subpath %q))\n", workspace))
	}
	if req.Policy.AllowNetwork {
		sb.WriteString("(allow network*)\n")
	} else {
		sb.WriteString("(deny network*)\n")
	}
	return sb.String()
}
