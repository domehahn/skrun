# Evaluation mode (`skrun exec --evaluation`) and resource limits

Requirements: ADP-E07 (production skill supply chain): a skill becomes `complete=true` only through a real evaluation, and an evaluation needs a place to
run an artifact nobody has admitted yet, without handing out a production-shaped authorization.

## What it is

`skrun exec --evaluation` implements section 7 of skeval's `docs/EVALUATION_AUTHORIZATION.md`. It runs ONE artifact tree, once, in the production-grade
sandbox (bubblewrap on Linux, never the development backend) against an **Evaluation Authorization (EA)**: a DSSE envelope of payload type
`application/vnd.skeval.evaluation-authorization.v1+json`, signed by an `evaluation-authorizer` key.

It needs no skgate decision and does not talk to skgate. It is **not** an admission decision, not an execution authorization and not evidence:

* the payload type and the audience (`skrun-evaluation`) differ from skgate's; `exec --production` refuses an EA, and `exec --evaluation` refuses a
  skgate decision, an execution authorization, an Evaluation Record or any other payload type before it parses anything;
* the environment must be `assurance-<name>` (a production name is refused) and equal to `--environment`;
* the key file (`--evaluation-key-file`) holds the evaluation-authorizer key(s) (hex key or key set with validity windows and revocation, the format of
  `--skgate-key-file`). It is never the skgate decision key;
* the receipt carries `"mode": "evaluation"`. A production receipt has no `mode` member at all (byte-identical to Decision Contract v1 receipts), and
  `skrun receipt verify` accepts an evaluation receipt only with `--mode evaluation` (and refuses a production receipt there).

```
skrun exec --evaluation \
  --evaluation-authorization ea.json --evaluation-key-file authorizer.pub --evaluation-replay-dir /var/lib/skrun/ea-used \
  --runner-key-id sha256:<key id of the evaluation runner> --environment assurance-eval \
  --artifact-dir tree/ --workspace ws/ --receipt receipt.json --sign-key-file receipt.key --capture-output \
  [--package skill.tgz] -- /usr/bin/dash -c '...'
```

## What is verified (all fail closed, before anything is spent or started)

Signature by a trusted evaluation-authorizer key (key id = fingerprint, active now and when the EA was issued); `purpose == evaluation`; schema;
`environment` is `assurance-*` and equals `--environment`; `audience == skrun-evaluation`; `artifact_digest` equals the digest of the directory about
to run (recomputed by skrun; the run itself works on a snapshot, as in production); `runner_key_id` equals `--runner-key-id`; `issued_at`/`expires_at`
valid now, lifetime at most one hour; every `grants` value false; no secrets, no production data, no host credentials, no docker socket; `model` valid;
all limits present and inside the ranges; unknown and duplicate JSON members refused. `--package` additionally checks that the archive has the EA's
`package_digest` and unpacks to the bound tree.

## Single use, and the execution budget

An Evaluation Authorization pays for `capabilities.limits.max_executions` (1..256) sandbox executions: one per case of the specification. Every
execution presents its own `--attempt-id`; skrun spends one numbered use slot (`<--evaluation-replay-dir>/<authorization_id>/use-NNN`) and the attempt
id itself (`attempt-<id>`), both by exclusive create, after verification and BEFORE the command starts. The (max_executions+1)th execution, a repeated
attempt id, and a second invocation from another process are refused (`already used`) and produce no receipt; a crash or a failing command does not give a
use back. Tested with 32 concurrent consumers over 5 slots: exactly 5 win.

A case may run with LESS than the authorization grants: `--narrow-timeout-seconds`, `--narrow-max-output-bytes`, `--narrow-max-memory-mb`,
`--narrow-max-pids`, `--narrow-no-workspace-write`. A value above the grant is refused, never clamped.

## The forced profile (derived only from the EA)

Read-only artifact snapshot; workspace writable only if `capabilities.workspace_write`; tmpfs `/tmp` and a private `TMPDIR`; cleared environment, no
secrets; `--unshare-all` (no network). `network: "stub-only"` is refused for now: skrun cannot yet bind a runner-owned stub endpoint into the sandbox, so
the EA must say `none`. Resource limits come from the EA: `max_memory_mb` (RLIMIT_AS), `max_pids` (RLIMIT_NPROC), `max_cpu_seconds` (RLIMIT_CPU), 256 open
files, `timeout_seconds`, `max_output_bytes`.

## What the receipt reports beyond production

`mode`, `evaluation_authorization_id`, `evaluation_authorization_digest` (sha256 of the signed payload), `executable_path`/`executable_sha256` (the binary
skrun resolved and started, observed; an EA does not pin executables), `observed_writes` (what the process actually changed in the workspace: created /
modified / deleted with sha256, symlinks recorded as links and never followed; computed outside the sandbox from a before/after snapshot) and
`resource_usage.cpu_ms` / `peak_memory_kb` (kernel accounting of the process tree).

Not reported: observed denials (the receipt still lists the policy-derived `denied_actions`), a peak process count, writes to `/tmp` inside the sandbox
(tmpfs, invisible by design).

## Resource limits on Linux (fix)

bubblewrap has no `--rlimit-*` options. `skrun` used to pass `--rlimit-as/--rlimit-nproc/--rlimit-nofile`, so ANY policy with `resource_limits` made
every Linux run fail with `bwrap: Unknown option --rlimit-as`. The Linux backend now runs util-linux `prlimit` INSIDE the sandbox, which sets
`--as`, `--nproc`, `--nofile`, `--cpu` (soft and hard) on itself and execs the command (inherited by everything it forks). The pinned executable is
unchanged (prlimit is a wrapper in front of it; the pin is checked before the start as before). A missing `prlimit` refuses the run instead of running
unlimited. New policy field `resource_limits.max_cpu_seconds`; `max_cpus` (a CPU count) has no rlimit and is not enforced by the Linux backend.

## Tests

`scripts/linux-test.sh` runs the whole suite in a Linux container (`scripts/Dockerfile.linux-test`: bubblewrap, util-linux, python3; the container needs
`seccomp=unconfined`, `apparmor=unconfined` and `SYS_ADMIN` so bubblewrap can create namespaces). The real-sandbox tests skip with a message elsewhere.
`scripts/mutation_check_evaluation.py` breaks each check once and requires the Linux test run to fail.

## Not done

* `network: "stub-only"` (runner-owned stub endpoint bind-mounted into the sandbox).
* Observed capability denials; per-run peak process count; observed writes outside the workspace.
* Pinning the interpreter exec'd by a wrapper (`sh -c ... python3`): only the started binary is recorded.
* macOS Seatbelt evaluation runs (the Seatbelt backend aborts on Darwin 25.3 hosts, see skeval `docs/EVALUATION_RECORD.md` section 8).

## Pinned executables, peak process count (cycle 3, ADP-E07-R004, R005, R020)

* `capabilities.executables` (at least one `{name, sha256}`) lists the binaries, interpreters included, an evaluation may start. skgate writes them from
  `policy.evaluation.executables`; skrun resolves the command, hashes the file and refuses (before a use is spent) anything not pinned by base name and
  sha256; skeval's adapter and verifier refuse a receipt whose `executable_path`/`executable_sha256` is not one of the pins. Only the binary skrun
  starts is pinned: a script started by a pinned shell can call other binaries inside the sandbox (read-only system trees, no network, no secrets), which
  is why the sandbox, not the pin, bounds what they can do.
* `resource_usage.peak_pids` is the peak size of the sandboxed process tree as sampled from /proc every 2 ms (Linux; a lower bound, wrappers included).
  The enforcement of the limit remains RLIMIT_NPROC; skeval refuses a receipt above `max_pids`.

### Not done (honest gaps)

* **Observed denials** (ADP-E07-R005): bubblewrap and the rlimits refuse silently (EACCES/EROFS/ENOSPC), skrun does not see which operation was denied.
  Observing them needs a seccomp user-notification or audit supervisor; until then `denied_actions` in an evaluation receipt is empty by construction and
  no verifier may read an empty list as "nothing was attempted".
* **stub-only network** (ADP-E07-R004, R005): `network: stub-only` is refused at every layer. Offering it needs a stub endpoint inside the sandbox, a
  recorded transcript and a verifier that replays it; none exists.
