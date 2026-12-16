#!/usr/bin/env python3
"""Mutation check for skrun's evaluation mode and the resource-limit fix.

Breaks each security-relevant check once, requires that the Linux test run (scripts/linux-test.sh: real bubblewrap, real prlimit) fails, and restores the
file byte for byte. Exit status 0 only if every mutant was killed.
usage: scripts/mutation_check_evaluation.py
"""
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEL = "./internal/runtime ./internal/evaluation ./cmd/skrun"

# (name, file | [(file, old, new)...], old, new)
M = [
    ('evaluation: production environment accepted (both checks)', [('internal/evaluation/evaluation.go', 'if !strings.HasPrefix(e.Environment, AssurancePrefix) || len(e.Environment) == len(AssurancePrefix) {', 'if false {'), ('internal/evaluation/evaluation.go', 'if !strings.HasPrefix(p.Environment, AssurancePrefix) || p.Environment != e.Environment {', 'if p.Environment != e.Environment {')], None, None),
    ('evaluation: other environment accepted', 'internal/evaluation/evaluation.go', 'p.Environment != e.Environment {\n\t\treturn fmt.Errorf("environment', 'false {\n\t\treturn fmt.Errorf("environment'),
    ('evaluation: audience not checked', 'internal/evaluation/evaluation.go', 'if p.Audience != Audience {', 'if false {'),
    ('evaluation: artifact digest not bound', 'internal/evaluation/evaluation.go', '!digestRe.MatchString(p.ArtifactDigest) || p.ArtifactDigest != e.ArtifactDigest', 'false'),
    ('evaluation: runner key not bound', 'internal/evaluation/evaluation.go', 'if p.RunnerKeyID != e.RunnerKeyID {', 'if false {'),
    ('evaluation: expiry not enforced', 'internal/evaluation/evaluation.go', 'case !e.Now.Before(exp):', 'case false:'),
    ('evaluation: not-yet-valid accepted', 'internal/evaluation/evaluation.go', 'case iat.After(e.Now.Add(skew)) || e.Now.Before(iat.Add(-skew)):', 'case false:'),
    ('evaluation: lifetime beyond an hour accepted', 'internal/evaluation/evaluation.go', 'case !exp.After(iat) || exp.Sub(iat) > MaxLifetime || exp.Sub(e.Now) > MaxLifetime:', 'case false:'),
    ('evaluation: grants ignored', 'internal/evaluation/evaluation.go', 'if p.Grants != (Grants{}) {', 'if false {'),
    ('evaluation: network any accepted', 'internal/evaluation/evaluation.go', '\tdefault:\n\t\treturn fmt.Errorf("network %q is not allowed", c.Network)', '\tdefault:'),
    ('evaluation: stub-only accepted without a stub endpoint', 'internal/evaluation/evaluation.go', 'case "stub-only":\n\t\treturn errors.New(', 'case "stub-only":\n\t\treturn nil // errors.New('),
    ('evaluation: secrets accepted', 'internal/evaluation/evaluation.go', 'if len(c.Secrets) != 0 {', 'if false {'),
    ('evaluation: production data / host credentials / docker socket accepted', 'internal/evaluation/evaluation.go', 'if c.ProductionData || c.HostCredentials || c.DockerSocket {', 'if false {'),
    ('evaluation: timeout lower bound unchecked', 'internal/evaluation/evaluation.go', 'if l.TimeoutSeconds < 1 ||', 'if false ||'),
    ('evaluation: memory lower bound unchecked', 'internal/evaluation/evaluation.go', 'l.MaxMemoryMB < 1 ||', 'false ||'),
    ('evaluation: pids lower bound unchecked', 'internal/evaluation/evaluation.go', 'l.MaxPIDs < 1 ||', 'false ||'),
    ('evaluation: output lower bound unchecked', 'internal/evaluation/evaluation.go', 'l.MaxOutputBytes < 1 ||', 'false ||'),
    ('evaluation: cpu lower bound unchecked', 'internal/evaluation/evaluation.go', 'l.MaxCPUSeconds < 1 ||', 'false ||'),
    ('evaluation: execution budget lower bound unchecked', 'internal/evaluation/evaluation.go', 'l.MaxExecutions < 1 ||', 'false ||'),
    ('evaluation: purpose unchecked', 'internal/evaluation/evaluation.go', 'if p.Purpose != "evaluation" {', 'if false {'),
    ('evaluation: payload key_id unchecked', 'internal/evaluation/evaluation.go', 'if p.KeyID != key.KeyID {', 'if false {'),
    ('evaluation: rotated-out key accepted', 'internal/evaluation/evaluation.go', 'case !key.ActiveAt(iat):', 'case false:'),
    ('evaluation: no trusted key still verifies', 'internal/evaluation/evaluation.go', 'if e.Keys.Empty() {', 'if false {'),
    ('evaluation: a use slot can be spent twice (no exclusive create)', 'internal/evaluation/evaluation.go', 'fmt.Sprintf("use-%03d", i)), os.O_CREATE|os.O_EXCL|os.O_WRONLY', 'fmt.Sprintf("use-%03d", i)), os.O_CREATE|os.O_WRONLY'),
    ('evaluation: an attempt id can run twice (no exclusive create)', 'internal/evaluation/evaluation.go', '"attempt-"+attempt), os.O_CREATE|os.O_EXCL|os.O_WRONLY', '"attempt-"+attempt), os.O_CREATE|os.O_WRONLY'),
    ('evaluation: profile allows the network', 'internal/evaluation/evaluation.go', 'AllowNetwork:        false,', 'AllowNetwork:        true,'),
    ('evaluation: profile always allows workspace writes', 'internal/evaluation/evaluation.go', 'AllowWorkspaceWrite: c.WorkspaceWrite && !n.NoWorkspaceWrite,', 'AllowWorkspaceWrite: true,'),
    ('evaluation: profile passes secrets', 'internal/evaluation/evaluation.go', 'AllowedSecrets:      []string{},', 'AllowedSecrets:      []string{"HOME"},'),
    ('exec --evaluation: replay refusal dropped', 'cmd/skrun/evaluation.go', 'return fmt.Errorf("evaluation authorization not consumed, refusing to run: %w", err)', 'fmt.Println(err)'),
    ('exec --evaluation: combinable with --production', 'cmd/skrun/evaluation.go', 'if len(a.conflicting) > 0 {', 'if false {'),
    ('exec --evaluation: receipt not marked as evaluation', 'cmd/skrun/evaluation.go', 'Mode: receipt.ModeEvaluation, EvaluationAuthorizationID', 'Mode: "", EvaluationAuthorizationID'),
    ('receipt verify: evaluation receipt passes as production receipt', 'cmd/skrun/main.go', 'case *mode == "production" && rc.Mode != "":', 'case false:'),
    ('receipt verify: production receipt passes as evaluation receipt', 'cmd/skrun/main.go', 'case *mode == "evaluation" && rc.Mode != receipt.ModeEvaluation:', 'case false:'),
    ('runtime: workspace writes not observed', 'internal/runtime/runtime.go', 'rc.ObservedWrites = diffWorkspace(wsBefore, wsAfter)', 'rc.ObservedWrites = nil'),
    ('workspace: modified files not observed', 'internal/runtime/workspace.go', 'case a != b:', 'case false:'),
    ('workspace: deleted files not observed', 'internal/runtime/workspace.go', 'if _, ok := after[p]; !ok {', 'if false {'),
    ('runtime: executable not recorded', 'internal/runtime/runtime.go', 'rc.ExecutablePath = absCmd', ''),
    ('limits: address-space limit dropped', 'internal/runtime/limits.go', 'a = append(a, fmt.Sprintf("--as=%d", int64(l.MaxMemoryMB)*1024*1024))', ''),
    ('limits: open-files limit dropped', 'internal/runtime/limits.go', 'a = append(a, fmt.Sprintf("--nofile=%d", l.MaxFDs))', ''),
    ('limits: cpu limit dropped', 'internal/runtime/limits.go', 'a = append(a, fmt.Sprintf("--cpu=%d", l.MaxCPUSeconds))', ''),
    ('limits: pid limit dropped', 'internal/runtime/limits.go', 'a = append(a, fmt.Sprintf("--nproc=%d", l.MaxPIDs))', ''),
    ('linux backend: bubblewrap rlimit option (the original bug)', 'internal/runtime/backend_linux.go', '\targs = append(args, "--chdir", "/workspace",', '\targs = append(args, "--rlimit-as", "1073741824")\n\targs = append(args, "--chdir", "/workspace",'),
    ('evaluation: an unpinned executable starts', 'cmd/skrun/evaluation.go', 'if err := ea.CheckExecutable(command, sum); err != nil {', 'if false {'),
    ('evaluation: another file under a pinned name starts', 'internal/evaluation/evaluation.go', 'if x.SHA256 != resolvedSHA256 {', 'if false {'),
    ('evaluation: an authorization without pins verifies', 'internal/evaluation/evaluation.go', 'if len(c.Executables) == 0 || len(c.Executables) > 32 {', 'if false {'),
    ('evaluation: a pin may be a path', 'internal/evaluation/evaluation.go', 'x.Name != filepath.Base(x.Name) ||', 'false ||'),
    ('runtime: peak pids not reported', 'internal/runtime/runtime.go', 'rc.ResourceUsage.PeakPIDs = req.Usage.CPUMS, req.Usage.PeakMemoryKB, req.Usage.PeakPIDs', 'rc.ResourceUsage.PeakPIDs = req.Usage.CPUMS, req.Usage.PeakMemoryKB, 0'),
]


def run():
    p = subprocess.run([str(ROOT / "scripts" / "linux-test.sh")] + shlex.split(SEL), cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-300:]


def main():
    # a killed run (timeout, coordinator) must still restore the mutated file: turn SIGTERM/SIGHUP into an exception so the finally blocks run
    import signal
    for sg in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sg, lambda *a: sys.exit(143))
    killed = survived = 0
    for name, f, old, new in M:
        if os.environ.get('MUT_ONLY') and not any(o in name for o in os.environ['MUT_ONLY'].split('|')):
            continue  # MUT_ONLY=a|b runs only the mutants whose name contains one of the parts
        edits = f if isinstance(f, list) else [(f, old, new)]
        saved, broken = {}, False
        for ef, eo, _ in edits:
            saved[ef] = (ROOT / ef).read_bytes()
            n = saved[ef].decode().count(eo)
            if n != 1:
                print(f"BROKEN   {name}: pattern occurs {n} times in {ef}")
                broken = True
        if broken:
            survived += 1
            continue
        try:
            for ef, eo, en in edits:
                (ROOT / ef).write_text((ROOT / ef).read_text().replace(eo, en))
            rc, tail = run()
        finally:
            for ef, b in saved.items():
                (ROOT / ef).write_bytes(b)
        if rc != 0:
            print(f"KILLED   {name}")
            killed += 1
        else:
            print(f"SURVIVED {name}  <-- the tests did not notice")
            survived += 1
    print(f"\nkilled={killed} survived={survived}")
    sys.exit(1 if survived else 0)


main()
