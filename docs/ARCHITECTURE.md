# Architecture

## Boundary

`skrun` is the Runtime Execution Plane.

Inputs:
- immutable installed artifact
- artifact digest
- effective runtime policy produced/approved by `skgate`

Outputs:
- execution result
- runtime receipt
- denied-action evidence

`skrun` does not scan, admit, package, publish, or store skills.

## Production backend

Linux uses Bubblewrap with:
- unshared namespaces by default
- read-only system trees
- read-only artifact mount
- read-only workspace by default
- tmpfs `/tmp`
- cleared environment
- explicit secrets
- network namespace isolation unless policy explicitly enables networking

macOS uses Seatbelt (`sandbox-exec`) with a minimal generated profile (`seatbeltProfile`):
- exec of the resolved (pinned) command only
- read: `/` itself, `/usr/lib`, `/usr/share`, `/System`, the system binary trees, the executable, the artifact snapshot, the workspace
- write: a per-run private temp dir (0700, `TMPDIR`, removed after the run); the workspace only when the policy allows it; `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`
- no access to `/tmp`, `/private/tmp`, `/private/var`, `/Library`, `/Users`, `/etc`
- network denied unless the policy allows it

In production the executable is pinned: the signed execution authorization names, per command, the resolved absolute path and the sha256 of the
binary; skrun refuses when PATH resolves to anything else.

The process backend exists solely for development/test mode and is marked insecure.
