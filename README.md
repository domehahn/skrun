# skrun

[![CI](https://github.com/domehahn/skrun/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skrun/actions/workflows/ci.yml)
[![Release](https://github.com/domehahn/skrun/actions/workflows/release.yml/badge.svg)](https://github.com/domehahn/skrun/actions/workflows/release.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skrun)](https://goreportcard.com/report/github.com/domehahn/skrun)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skrun.svg)](https://pkg.go.dev/github.com/domehahn/skrun)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skrun)](https://github.com/domehahn/skrun/blob/main/go.mod)
[![License](https://img.shields.io/github/license/domehahn/skrun)](https://github.com/domehahn/skrun/blob/main/LICENSE)
[![Release](https://img.shields.io/github/v/release/domehahn/skrun)](https://github.com/domehahn/skrun/releases)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/domehahn/skrun/badge)](https://scorecard.dev/viewer/?uri=github.com/domehahn/skrun)

`skrun` (**Skill Runtime Execution Plane**) is an open, policy-bound runtime execution and isolation engine for immutable AI agent skill artifacts.

It executes a skill artifact only when:

1. **Artifact Integrity**: Its deterministic directory digest matches the signed runtime policy;
2. **Command Allowlist**: The requested executable is explicitly permitted;
3. **Resource & Limits**: Memory, CPU, PID, and file descriptor limits are strictly enforced;
4. **Network & Tool Brokering**: Network access is unshared by default, with domain egress wildcard filtering and MCP tool brokers; and
5. **Fail-Closed Production Mode**: OS-native isolation (Linux Bubblewrap, macOS Seatbelt, Windows Job Objects) is active; insecure fallback is refused.

```text
artifact + policy ─> digest verification ─> policy gate ─> sandbox isolation ─> signed receipt
```

---

## Key Features & Security Posture

- **Fail-Closed Security**: Production mode (`--production`) strictly refuses to run if native OS sandbox tools are unavailable.
- **Cross-Platform Secure Backends**:
  - **Linux**: Bubblewrap (`bwrap`) with unshared namespaces, read-only mounts, and `rlimits`.
    Inside a container runtime (runc, gVisor) bwrap only starts under relaxed seccomp; measured in [docs/SANDBOX_COMPATIBILITY.md](docs/SANDBOX_COMPATIBILITY.md).
  - **macOS**: Native Seatbelt (`sandbox-exec`) sandbox profile generation.
  - **Windows**: Job Objects with process, memory, and restricted token isolation.
- **Cryptographic Provenance**: Production runs emit a **receipt v2**: a DSSE envelope (`application/vnd.skrun.receipt.v2+json`, skillspec `schemas/skrun-receipt-v2.schema.json`) signed by a receipt key from a key file or OpenBao Transit, carrying key id, package and tree digest, decision, authorization, environment, tenant, trace parent, result/abort data and output digests (never raw output). Development runs keep the v1 receipt.
- **Egress & MCP Brokering**: Domain wildcard filtering (`*.api.github.com`, `openai.com`) and MCP tool capability pattern matching (`filesystem/*`).
- **Secret Isolation**: Ambient environment is cleared. Secrets reach the sandbox only as files (`<NAME>_FILE`), never as argv or environment values; production redeems them from skvault leases.
- **Symlink & Traversal Resistance**: Symlinks and non-regular files are rejected during directory hashing to prevent sandbox escape vulnerabilities.
- **Zero Third-Party Dependencies**: Written entirely in Go with standard library components for security and auditability.

---

## Quick Start

### Installation

```bash
go install github.com/domehahn/skrun/cmd/skrun@latest
```

### Usage Examples

1. **Calculate Artifact Directory Hash**:
   ```bash
   skrun hash --artifact-dir examples/demo-artifact
   ```

2. **Validate Policy File**:
   ```bash
   skrun policy validate --policy examples/runtime-policy.template.json
   ```

3. **Execute Skill in Sandbox Mode**:
   ```bash
   skrun exec \
     --policy /path/to/runtime-policy.json \
     --artifact-dir examples/demo-artifact \
     --workspace . \
     --receipt /tmp/receipt.json \
     -- echo "Hello Agent"
   ```

4. **Execute in Production Isolation Mode** (needs a skgate *execution authorization* for this run; the admission decision alone is refused):
   ```bash
   SKRUN_SKGATE_TOKEN=<runner token> skrun exec \
     --production \
     --skgate-url https://skgate.example \
     --skgate-key-file /path/to/skgate-ed25519-public.hex-or-keyset.json \
     --authorization /path/to/authorization.json --run-id build-1234 \
     --environment production \
     --artifact-dir examples/demo-artifact \
     --workspace . \
     --sign-key-file /path/to/receipt-key.hex \
     --receipt /tmp/signed-receipt.json \
     -- ./my-skill-command
   ```

   A production run **requires a receipt key**: `--sign-key-file` (hex Ed25519 key, mode 0600) or OpenBao Transit
   (`--receipt-transit-addr https://bao:8200 --receipt-transit-key skrun-receipt --receipt-transit-token-file token`, or `SKRUN_TRANSIT_TOKEN`).
   `SKRUN_SIGNING_KEY` is refused with `--production` (decision D8). `--recheck-interval` must be between 100 ms and 5 min (0 is refused).
   All of this, and the optional `--decision` check below, is verified **before** the authorization is consumed. See
   [docs/RECEIPTS_AND_SECRETS.md](docs/RECEIPTS_AND_SECRETS.md).

   Before anything runs skrun verifies the authorization offline (signature by a configured skgate key, environment, artifact digest of the
   directory, run id, commands, expiry of at most one hour) and then **consumes it at skgate** (`--attempt-id` is the idempotency key: repeating the
   same attempt after a lost response or a restart is accepted, another attempt of a spent authorization is refused). If skgate cannot be reached or
   its signed answer does not verify, nothing runs. While the command runs, `--recheck-interval` (default 30 s) re-checks the decision and aborts
   the run on revocation (receipt v2 `result: ABORTED`, `abort_reason`, `aborted_at`). `--policy` is not accepted with `--production`.

   * `--package skill.tgz` (optional, recommended for skil-evidenced packages): the authorization binds the digest of the unpacked directory
     (`artifact_digest`, the signed `subject.tree_digest` of skil's evidence) and names the archive (`package_digest`). With `--package` skrun checks
     the archive's sha256 against `package_digest` and that unpacking it (in memory, regular files only, no links or escaping paths, packaging root
     removed as skil does) yields exactly the bound directory digest, before anything is consumed. Both digests follow the normative
     skillspec `docs/tree-digest.md` (all shared vectors pass, `internal/artifact/testdata/skillspec`).
   * `--decision evaluate-response.json` (optional) verifies the admission decision the authorization derives from and binds it to the
     authorization. With `--require-production-gate` and/or `--gate-id g1,g2` it must carry skgate's Decision Contract v1.1 envelope
     (`signed_decision_v1_1`) from a gate running with `--production`, a Transit-held key and an accepted gate id. Without those flags a v1-only
     decision is accepted (v1 compatibility).
   * The authorization pins the executable per command (`executables`: resolved path, sha256). skrun refuses, before consuming, when `PATH` resolves
     the command to another file or the binary changed; a command without a pin is refused unless `--allow-unpinned-executables`.
   * `--artifact-kind skill|hook` (default `skill`): what this run executes. skgate signs the kind of the admitted package into the
     authorization (`artifact_kind`: absent for a skill, `"hook"` for a hook; skillspec `docs/artifact-kinds.md`). skrun refuses, before
     consuming, unless the signed kind, this flag and the kind the package declares (`skill.yaml` `kind:`, default skill) are the same: a skill
     authorization never runs a hook and a hook authorization never runs a skill. A hook authorization must be single-use, live at most
     5 minutes and pin every command by sha256; `--allow-unpinned-executables` is refused for a hook.
   * `--stdout-file /abs/out --stderr-file /abs/err` (optional): hands the command's output to the caller (a broker that must return a tool
     result). The receipt carries only `stdout_digest`/`stderr_digest`; the files hold exactly the bytes those digests cover (policy-truncated),
     so the caller binds what it read to the signed receipt by recomputing sha256. Each path must be absolute and new (created `O_EXCL`, mode
     0600, never through a symlink) and lie outside the workspace and the artifact directory; checked before the authorization is consumed.
     Written only when the command started; not available with `--evaluation`.

4b. **Evaluate an unadmitted artifact once** (skeval Evaluation Authorization, assurance environment, no skgate decision; see [docs/EVALUATION_MODE.md](docs/EVALUATION_MODE.md)):
   ```bash
   skrun exec --evaluation --evaluation-authorization ea.json --evaluation-key-file authorizer.pub --evaluation-replay-dir ./ea-used \
     --runner-key-id sha256:<runner key id> --environment assurance-eval --artifact-dir tree/ --workspace ws/ \
     --sign-key-file receipt.key --receipt receipt.json --capture-output -- /usr/bin/dash -c './scripts/run.sh'
   skrun receipt verify --mode evaluation --receipt receipt.json --key <HEX_ED25519_PUBLIC_KEY>
   ```
   The authorization is single use, the receipt has `"mode": "evaluation"` and is refused by `receipt verify` without `--mode evaluation`.

5. **Verify Cryptographically Signed Receipt**:
   ```bash
   skrun receipt verify --receipt /tmp/signed-receipt.json --key <HEX_ED25519_PUBLIC_KEY>   # or --key-file <key set with rotation/revocation>
   ```
   A v2 envelope is verified strictly (payloadType, one signature, key selected by keyid, key valid at `finished_at`, no unknown or duplicate
   members, every schema rule). v1 receipts are still verified (deprecated, kept for one release).

6. **Check System Sandbox Health**:
   ```bash
   skrun doctor --production
   ```

---

## Admission decision vs execution authorization (skgate -> skrun)

skgate signs two different objects (full field lists in skgate's `docs/DECISION_CONTRACT.md`):

* the **admission decision** (`application/vnd.skgate.decision.v1+json`): "this artifact digest may be admitted to this environment". Reusable,
  long-lived, and **authorizes no execution**. skrun can verify it (`VerifyDecisionV1`) but `exec --production` refuses it with an explanation;
* the **execution authorization** (`application/vnd.skgate.execution-authorization.v1+json`): "this run, of this admitted artifact, may execute
  these commands, once, until a short expiry". It carries the runtime policy (`allowed_commands` narrowed to the run's commands).

`--skgate-key-file` is a hex Ed25519 public key or a JSON key set with validity windows and revocation, so keys can be rotated
(`{"keys":[{"key_id","public_key_hex","not_before","not_after","revoked"}]}`). skrun refuses unless: the signature verifies under a key that is
active now and was active at `issued_at`; the payload parses strictly; `audience` is `skrun`; `environment` equals `--environment`; the run id equals
`--run-id`; `artifact_digest` equals the digest of `--artifact-dir`; `commands` equal `runtime_policy.allowed_commands` and contain the command being
run; `expires_at` is in the future and at most one hour after `issued_at`; and skgate's signed consumption proof (bound to authorization, run,
attempt, artifact, environment and use number) verifies.

Not enforced by skrun, because it cannot know them: the skgate policy digest and the tenant (both are signed and end up in the receipt through the
authorization id). The security review is in [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).

The end-to-end test `cmd/skrun/e2e_test.go` builds skgate from a checkout (`SKGATE_SRC`, default `../skgate`; it must be a checkout that implements
the execution authorization API), runs `skgate serve --production` and the real `skrun exec --production` with a signed security evidence, and covers
refusal of the admission decision, run binding, single use, retry, restart, skgate down, mid-run revocation and a modified artifact. It is skipped,
with a message, only when no skgate checkout exists. Its evidence is a fixture until skil ships an evidence CLI (skil issue #130); set
`SKRUN_E2E_EVIDENCE_CMD` to a command called as `<cmd> <artifact-dir> <out-dir>` that writes `evidence.dsse.json` and `evidence-key.pem` to use the real one.
Against skgate main both end-to-end tests satisfy skgate's production invariants (docs/PRODUCTION_INVARIANTS.md there): the policy sets
`require_evaluation`, `require_complete` and `require_tree_digest`, the request carries a Verified Evaluation signed by a test evaluation-verifier
key (a test vector, not a real skeval run), the decision and evaluation-authorizer keys are held by a loopback OpenBao Transit stub and the gate
runs with `--gate-id` (`cmd/skrun/skgate_production_helper_test.go`).

---

## Secret Brokering

When a policy defines allowed secrets:

```json
"allowed_secrets": ["GITHUB_TOKEN"]
```

the sandboxed process gets the value **as a file**: `GITHUB_TOKEN_FILE` names it (`/run/secrets/GITHUB_TOKEN` in the Linux bubblewrap sandbox, a
0400 tmpfs file copied from a pipe fd; a 0400 file in the per-run private temp directory elsewhere). The value is never passed in bwrap's argv
(`--setenv NAME VALUE` was readable by every local user in `/proc/<pid>/cmdline`) nor in any environment variable. **Breaking:** a skill that read
`$GITHUB_TOKEN` must read `"$GITHUB_TOKEN_FILE"`.

* **Production**: secrets come only from skvault leases: `--vault-url`, `--vault-leases-file` (0600 JSON `{"GITHUB_TOKEN": "skv_..."}` from the
  orchestrator), runner token in `--vault-token-file` or `SKRUN_SKVAULT_TOKEN`, optional `--vault-ca-file`/`--vault-cert-file`/`--vault-key-file`/
  `--vault-domain`. Every allowed secret needs a lease; a revoked, expired, spent or mismatching lease refuses the run (no fallback).
  `SKRUN_SECRET_*` is never read in production.
* **Development** (`--policy`): the value of `SKRUN_SECRET_GITHUB_TOKEN` is used if present. Ambient host variables such as `GITHUB_TOKEN` or
  `AWS_SECRET_ACCESS_KEY` are never automatically inherited.

---

## Development & Build

```bash
make test
make vet
make build
```

Re-generate release SBOM, SLSA provenance, and SHA-256 checksums:

```bash
python3 scripts/generate_sbom.py \
  --artifact ./dist/skrun \
  --name skrun \
  --version 1.0.0 \
  --output dist/skrun.spdx.json \
  --provenance dist/skrun.slsa.json \
  --checksums dist/checksums.txt
```

---

## License

[MIT](LICENSE)
