# Changelog


## Unreleased (artifact kind `hook`)

- The execution authorization and the admission decision (v1 and v1.1) know the member `artifact_kind` (skgate docs/DECISION_CONTRACT.md
  "Artifact kind", skillspec docs/artifact-kinds.md): absent for a skill, `"hook"` for a hook. Any other value, including an explicit
  `"skill"`, is refused. A skill authorization is byte-for-byte what it was.
- `exec --artifact-kind skill|hook` (default `skill`). Before the authorization is consumed skrun refuses the run unless the kind skgate
  signed, the requested kind and the kind the package declares in `skill.yaml` (`kind:`; no manifest or no member means skill) are the same.
  A skill authorization never runs a hook, a hook authorization never runs a skill, in production and (package kind only) in development mode.
- A hook authorization must additionally be single-use, live at most 5 minutes and pin every command to an executable by sha256;
  `--allow-unpinned-executables` is refused for a hook.
- `--decision`: the decision and the authorization must name the same kind.
- `--artifact-kind` is refused with `--evaluation`; an Evaluation Authorization remains refused as an execution authorization for either kind.
- The package kind is read by a deliberately narrow reader (`internal/artifact/kind.go`, no YAML dependency) that refuses every manifest a
  YAML parser could read differently (flow/tagged/anchored root, merge key, second document, repeated or escaped `kind`, two manifests,
  symlink).
- Receipt v2 is unchanged and does not carry the kind (follow-up for skillspec/sktrace if wanted).
- Tests: `internal/policy/artifact_kind_test.go`, `internal/artifact/kind_test.go`, `cmd/skrun/artifact_kind_test.go`.
- End to end (`SKGATE_SRC`): `TestEndToEndHookKind` runs a real `skgate serve --production` and the skrun binary over both kinds (a
  skills-only gate admits no hook; kind confusion at admission, at issue and at run time; one sandboxed hook run; the single use is spent).
- Fix: both existing end-to-end tests failed at `skgate serve --production` startup against skgate main, whose production baseline requires
  `capabilities.deny` to contain `unrestricted_network` and `unrestricted_secret_access` and `capabilities.approval_required` to contain
  `external_api` and `filesystem_write`. The fixture policy now meets that baseline (the tests' policy was strengthened, no check removed).

## Unreleased (ADP-E05-R019: skrun as the broker's executor)

- `exec --stdout-file` / `--stderr-file`: the command's output for the caller, exactly the bytes the receipt's `stdout_digest` /
  `stderr_digest` cover. New absolute paths only (O_EXCL, 0600), outside workspace and artifact directory, checked before the authorization is
  consumed (tests: `TestOutputFilesRefusedBeforeConsume`, end-to-end step 2a). Not with `--evaluation`.
- Tests: both end-to-end tests meet skgate main's production invariants since skgate `7c1ec67c` (#13): `require_sbom`, `signatures.required`
  and `provenance.required`. The fixture evidence carries the skil evidence-pipeline members and a skil.skill-bom/v1 SBOM of the real files; the
  real-skil test signs the in-toto provenance with a separate builder key that skgate trusts as purpose `builder`. Before, both tests failed
  at `skgate serve --production` startup against skgate main.

## Unreleased (E07)

- `exec --production` refuses an Evaluation Authorization (`application/vnd.skeval.evaluation-authorization.v1+json`, bare or in the
  `signed_evaluation_authorization` member) with an explicit error, even if its signer were in the production key set, and refuses any
  `assurance-*` environment: assurance environments run evaluations only (`exec --evaluation`).
- The in-flight re-check aborts on skgate's new `policy-superseded` status (skgate `8e3891ad`: the policy changed since admission) with
  abort reason `recheck_failed` (test added).

## Unreleased (WP4: receipts, secrets, recheck)

### Breaking

- `skrun exec --production` refuses to run without a receipt key (`--sign-key-file`, mode 0600, or `--receipt-transit-addr` for OpenBao
  Transit) and refuses `SKRUN_SIGNING_KEY` in the environment (decision D8). Checked before the authorization is consumed.
- Production receipts are **receipt v2** DSSE envelopes (`application/vnd.skrun.receipt.v2+json`, skillspec schema) instead of v1 JSON. Verifiers
  that only know v1 (sktrace `pkg/receipt`) cannot verify them until they add v2 (WP9). The free-text `aborted` member is replaced by
  `result: ABORTED`, `aborted_at` and `abort_reason`.
- Owner-only credential files are enforced on Windows too: the receipt key, skvault lease/token and Transit token files were not checked there
  (the mode check was skipped); they are now checked against the file's DACL (see docs/RECEIPTS_AND_SECRETS.md), and the per-run temp directory
  gets an owner-only DACL.
- `--recheck-interval` must be within 100 ms..5 min in production (`0` is refused).
- Secrets reach the sandbox only as files named by `<NAME>_FILE` (Linux: tmpfs `/run/secrets/<NAME>` copied from a pipe fd), never as
  environment values or bwrap argv. Skills reading `$NAME` must read `"$NAME_FILE"`.
- Production secrets come only from skvault leases (`--vault-url`, `--vault-leases-file`, `--vault-token-file`); `SKRUN_SECRET_*` is not read in
  production. The runtime package no longer reads `SKRUN_SECRET_*` at all (development runs resolve it in the CLI).
- Tree digest follows skillspec `docs/tree-digest.md` v1: archives and directories that the spec refuses are refused (`..` segments anywhere,
  backslash, control characters, invalid UTF-8, drive letters, NFC/case collisions, file/directory conflicts, pax global headers, zip
  encryption/name mismatch/MS-DOS directory attribute/directory entries with data/non-ASCII names without the UTF-8 flag, empty trees,
  symlink roots). Every digest of an accepted tree is unchanged (golden vector unchanged).

### Added

- `internal/receipt`: `ReceiptV2`, `SignV2`, `VerifyV2`, `ToV2`, `Signer` (file, memory, `TransitSigner`).
- `skrun receipt verify --key-file` (key set with validity windows and revocation); v2 verification.
- `--trace-parent` (else `TRACEPARENT`, else a new trace) recorded in the receipt.
- `--decision`, `--require-production-gate`, `--gate-id`: optional verification of skgate's admission decision, Decision Contract v1.1
  (`production`, `gate_id`, `key_custody`) when present, bound to the authorization. v1 decisions stay accepted without the requirements.
- `internal/secret.SkvaultProvider` (skvault runner API), `LoadLeases`, `ReadTokenFile`, `Resolve`.
- SIGINT/SIGTERM abort a production run with `abort_reason: signal` and a signed receipt.
- skillspec tree-digest vectors (commit 6713047) and receipt-v2 schema copies in testdata, run in `go test`.

### Fixed

- `DecisionPayloadV1` accepts skgate's optional `tenant` member (a decision with a tenant was refused as carrying an unknown member).
- `requireSandbox` in the Linux runtime tests binds `/lib64`, so the bubblewrap tests run instead of being skipped on x86-64 hosts.

### Deprecated

- v1 receipt verification (raw Ed25519 over `json.Marshal`) is kept for one release.
