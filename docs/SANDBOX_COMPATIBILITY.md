# Bubblewrap inside container runtimes: measured compatibility (ADP-E05-R020)

skrun's production Linux backend is bubblewrap (`bwrap --unshare-all`, `--proc`, `--dev`, read-only binds, rlimits through `prlimit`). When skrun
itself runs inside a container (for example inside ADP's gVisor sandbox), bwrap has to create user, mount, PID, IPC, UTS and network namespaces
there. Whether it can depends on the runtime and the container's flags. This file records what was **measured**, not assumed.

`scripts/measure-sandbox-compat.sh [out.md]` reproduces it: for every configuration it starts a fresh container, runs a bwrap probe with the
namespaces skrun unshares, then skrun's own runtime test binary (`internal/runtime`: breakout, rlimit, secret delivery, executable pin and
evaluation tests against the real backend). A row is COMPATIBLE only if the probe succeeds, no test fails, and no test skips because bubblewrap
cannot start. The script measures only and changes no default.

## Result (local measurement, 2026-12-21)

Host: kernel 6.18.44, Docker 29.9.3, gVisor `runsc release-20261214.0` (platform systrap), skrun `3210fc6b`. Image: Ubuntu 24.04 with
bubblewrap 0.9.0, util-linux, python3. "Hardened" = ADP's sandbox flags: `--user 1500:1500 --cap-drop ALL --security-opt no-new-privileges
--read-only --network none`.

| configuration | runtime | relaxation vs. ADP sandbox flags | bwrap probe | runtime tests (pass/fail/skip) | sandbox-unavailable skips | result |
|---|---|---|---|---|---|---|
| runc-hardened | runc | none | refused | 17/2/6 | 6 | INCOMPATIBLE |
| runc-hardened-unconfined | runc | seccomp, AppArmor and masked /proc paths disabled | ok | 25/0/0 | 0 | COMPATIBLE |
| runc-linux-test | runc | root, CAP_SYS_ADMIN, seccomp, AppArmor, masked /proc paths (scripts/linux-test.sh) | ok | 25/0/0 | 0 | COMPATIBLE |
| runsc-hardened | runsc | none | refused | 17/2/6 | 6 | INCOMPATIBLE |
| runsc-hardened-root | runsc | root user inside gVisor | refused | 17/2/6 | 6 | INCOMPATIBLE |
| runsc-hardened-sysadmin | runsc | CAP_SYS_ADMIN (gVisor-emulated) | refused | 17/2/6 | 6 | INCOMPATIBLE |
| runsc-hardened-seccomp-unconfined | runsc | in-sandbox OCI seccomp profile off (gVisor keeps its own host seccomp filter) | ok | 25/0/0 | 0 | COMPATIBLE |

What it means:

* **Under the hardened flags bwrap does not start, in runc or in gVisor.** The refusal comes from the container's default seccomp profile
  (Docker's / Kubernetes' `RuntimeDefault` denies `unshare`/`clone` with new namespaces to a process without `CAP_SYS_ADMIN`). gVisor applies the
  OCI seccomp profile inside the sandbox (`oci-seccomp=true`), so it refuses the same way. Root or an emulated `CAP_SYS_ADMIN` inside gVisor does
  not change that; turning the in-sandbox profile off does.
* In the incompatible rows skrun **fails closed**: the two failing tests are the ones that require the production backend to run
  (`the production backend is available but cannot run`), and the six skips are the rlimit/secret tests that need a working sandbox. No run
  falls back to an unsandboxed execution.
* The only compatible rows need a relaxation: seccomp off (and, for runc, AppArmor and masked /proc paths off too). **None of them is adopted.**
  No default, Helm value or ADP sandbox flag is changed by this measurement.

## Consequence

* skrun keeps refusing to run without a working bubblewrap sandbox (`Secure()` backend required in production).
* Running skrun nested inside ADP's gVisor sandbox job is **not supported** with the current hardening. Making it work would need a seccomp
  profile that additionally allows namespace creation inside the gVisor sandbox; that is a security decision for the maintainers (it widens the
  syscall surface the workload sees, although gVisor's own host filter stays) and is not taken here.
* Not measured: a Kubernetes pod with `runtimeClassName: gvisor` on a real cluster (cluster tests stay blocked until the test plan is approved),
  other gVisor platforms (KVM/ptrace), cgroup-v2 delegation inside the sandbox.
