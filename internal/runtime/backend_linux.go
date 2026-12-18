//go:build linux

package runtime

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type bubblewrapBackend struct{ path string }

func (b bubblewrapBackend) Name() string { return "linux-bubblewrap" }
func (b bubblewrapBackend) Secure() bool { return true }
func secureBackend() (Backend, error) {
	p, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("production mode requires bubblewrap: %w", err)
	}
	return bubblewrapBackend{path: p}, nil
}
func (b bubblewrapBackend) Run(ctx context.Context, req Request, stdout, stderr io.Writer) error {
	cmd, feed, err := b.command(ctx, req)
	if err != nil {
		return err
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err = cmd.Start(); err != nil {
		feed(false)
		return err
	}
	feed(true)
	var sampler *pidSampler
	if req.Usage != nil {
		sampler = startPIDSampler(cmd.Process.Pid)
	}
	err = cmd.Wait()
	req.Usage.record(cmd.ProcessState)
	if sampler != nil {
		req.Usage.PeakPIDs = sampler.Stop()
	}
	return err
}

// command builds the bubblewrap invocation. Secrets are handed over through pipes: each value is written into a pipe whose read end bwrap gets
// as an inherited fd (--file FD /run/secrets/NAME copies it into the sandbox's tmpfs, mode 0400). The values never appear in bwrap's argv
// (world-readable in /proc/<pid>/cmdline) nor in any environment; the sandboxed process finds them through <NAME>_FILE. feed(started) writes the
// values after the start (or just closes the pipes when the start failed) and closes the parent's read ends.
func (b bubblewrapBackend) command(ctx context.Context, req Request) (*exec.Cmd, func(bool), error) {
	noop := func(bool) {}
	artifact, err := cleanAbs(req.ArtifactDir)
	if err != nil {
		return nil, noop, err
	}
	workspace, err := cleanAbs(req.Workspace)
	if err != nil {
		return nil, noop, err
	}
	args := []string{"--die-with-parent", "--new-session", "--unshare-all", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/workspace", "--dir", "/artifact"}
	for _, p := range []string{"/usr", "/bin", "/lib", "/lib64", "/usr/local"} {
		if _, err := os.Stat(p); err == nil {
			args = append(args, "--ro-bind", p, p)
		}
	}
	// A pinned executable outside the system trees (for example /opt/tool/bin/x) is mounted read-only as that single file: the same "exec only the
	// resolved command" rule the darwin profile has. Nothing else outside the trees is visible.
	if !underAny(req.Command, []string{"/usr", "/bin", "/lib", "/lib64"}) {
		args = append(args, "--ro-bind", req.Command, req.Command)
	}
	args = append(args, "--ro-bind", artifact, "/artifact")
	if req.Policy.AllowWorkspaceWrite {
		args = append(args, "--bind", workspace, "/workspace")
	} else {
		args = append(args, "--ro-bind", workspace, "/workspace")
	}
	if req.Policy.AllowNetwork {
		args = append(args, "--share-net")
	}
	// Resource limits: bubblewrap has no --rlimit-* options (it fails with "Unknown option"), so they are applied by util-linux prlimit, which runs
	// INSIDE the sandbox and execs the command after setting RLIMIT_AS / NPROC / NOFILE / CPU on itself (inherited by the command and everything it
	// forks). prlimit is a hard dependency when limits are requested: a missing prlimit refuses the run (fail closed) instead of running unlimited.
	limitArgs := PrlimitArgs(req.Policy.ResourceLimits)
	var prlimit string
	if len(limitArgs) > 0 {
		var err error
		if prlimit, err = exec.LookPath("prlimit"); err != nil {
			return nil, noop, fmt.Errorf("resource limits are requested but prlimit (util-linux) is not installed: refusing to run without them: %w", err)
		}
		if prlimit, err = filepath.EvalSymlinks(prlimit); err != nil {
			return nil, noop, err
		}
		if !underAny(prlimit, []string{"/usr", "/bin", "/lib", "/lib64"}) {
			args = append(args, "--ro-bind", prlimit, prlimit)
		}
	}
	var (
		readEnds, writeEnds []*os.File
		values              []string
	)
	closeAll := func() {
		for _, f := range append(readEnds, writeEnds...) {
			_ = f.Close()
		}
	}
	if len(req.Secrets) > 0 {
		args = append(args, "--tmpfs", SecretsDir)
		for i, name := range sortedKeys(req.Secrets) {
			r, w, err := os.Pipe()
			if err != nil {
				closeAll()
				return nil, noop, err
			}
			readEnds, writeEnds, values = append(readEnds, r), append(writeEnds, w), append(values, req.Secrets[name])
			// ExtraFiles[i] is fd 3+i in bwrap
			args = append(args, "--perms", "0400", "--file", strconv.Itoa(3+i), SecretsDir+"/"+name)
		}
	}
	args = append(args, "--chdir", "/workspace", "--clearenv", "--setenv", "PATH", os.Getenv("PATH"), "--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp", "--setenv", "LANG", "C.UTF-8")
	if len(req.Secrets) > 0 {
		args = append(args, "--setenv", "SKRUN_SECRETS_DIR", SecretsDir)
		for _, name := range sortedKeys(req.Secrets) {
			args = append(args, "--setenv", name+"_FILE", SecretsDir+"/"+name) // a path, never the value
		}
	}
	// Command identity was resolved before entering the sandbox and the containing system trees are read-only.
	if !filepath.IsAbs(req.Command) {
		closeAll()
		return nil, noop, fmt.Errorf("resolved command must be absolute")
	}
	args = append(args, "--")
	if prlimit != "" {
		args = append(args, prlimit)
		args = append(args, limitArgs...)
		args = append(args, "--")
	}
	args = append(args, req.Command)
	args = append(args, req.Args...)
	cmd := exec.CommandContext(ctx, b.path, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.ExtraFiles = readEnds
	feed := func(started bool) {
		for _, r := range readEnds {
			_ = r.Close() // bwrap holds its own copy
		}
		for i, w := range writeEnds {
			if started {
				go func(w *os.File, v string) {
					_, _ = io.WriteString(w, v)
					_ = w.Close()
				}(w, values[i])
			} else {
				_ = w.Close()
			}
		}
	}
	return cmd, feed, nil
}

// underAny reports whether p is inside one of the trees.
func underAny(p string, trees []string) bool {
	for _, t := range trees {
		if p == t || strings.HasPrefix(p, t+"/") {
			return true
		}
	}
	return false
}
