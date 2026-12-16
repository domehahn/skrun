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
  - **macOS**: Native Seatbelt (`sandbox-exec`) sandbox profile generation.
  - **Windows**: Job Objects with process, memory, and restricted token isolation.
- **Cryptographic Provenance**: Generates Ed25519-signed runtime receipts capturing execution status, stdout/stderr, truncated output markers, and denied actions.
- **Egress & MCP Brokering**: Domain wildcard filtering (`*.api.github.com`, `openai.com`) and MCP tool capability pattern matching (`filesystem/*`).
- **Secret Isolation**: Ambient environment is cleared. Secrets are brokered explicitly via `SKRUN_SECRET_<NAME>` mapping.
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

   Before anything runs skrun verifies the authorization offline (signature by a configured skgate key, environment, artifact digest of the
   directory, run id, commands, expiry of at most one hour) and then **consumes it at skgate** (`--attempt-id` is the idempotency key: repeating the
   same attempt after a lost response or a restart is accepted, another attempt of a spent authorization is refused). If skgate cannot be reached or
   its signed answer does not verify, nothing runs. While the command runs, `--recheck-interval` (default 30 s) re-checks the decision and aborts
   the run on revocation (`receipt.aborted`). `--policy` is not accepted with `--production`.

   * `--package skill.tgz` (optional, recommended for skil-evidenced packages): the authorization binds the digest of the unpacked directory
     (`artifact_digest`, the signed `subject.tree_digest` of skil's evidence) and names the archive (`package_digest`). With `--package` skrun checks
     the archive's sha256 against `package_digest` and that unpacking it (in memory, regular files only, no links or escaping paths, packaging root
     removed as skil does) yields exactly the bound directory digest, before anything is consumed.
   * The authorization pins the executable per command (`executables`: resolved path, sha256). skrun refuses, before consuming, when `PATH` resolves
     the command to another file or the binary changed; a command without a pin is refused unless `--allow-unpinned-executables`.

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
   skrun receipt verify --receipt /tmp/signed-receipt.json --key <HEX_ED25519_PUBLIC_KEY>
   ```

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

---

## Secret Brokering

When a policy defines allowed secrets:

```json
"allowed_secrets": ["GITHUB_TOKEN"]
```

`skrun` injects `GITHUB_TOKEN` into the execution environment **only** if `SKRUN_SECRET_GITHUB_TOKEN` is present in the host environment. Ambient host variables such as `GITHUB_TOKEN` or `AWS_SECRET_ACCESS_KEY` are never automatically inherited.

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
