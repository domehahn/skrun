# Receipts v2, receipt keys, re-check bounds and secrets (WP4)

## Receipt v2

`skrun exec --production` writes only **receipt v2**: a DSSE envelope

```json
{"payloadType": "application/vnd.skrun.receipt.v2+json", "payload": "<base64>", "signatures": [{"keyid": "sha256:<hex>", "sig": "<base64>"}]}
```

signed with Ed25519 over `PAE(payloadType, payload)` by a key of purpose `receipt-signer` (decision D2; skillspec
`docs/payload-types.md` §4). The payload follows skillspec `schemas/skrun-receipt-v2.schema.json` exactly (a copy is in
`internal/receipt/testdata/skillspec`, and `internal/receipt/v2_test.go` validates produced receipts against it):

| member | source |
|---|---|
| `key_id` | `sha256:<hex of sha256(public key)>` of the receipt key; equals the DSSE `keyid` |
| `package_digest` | the authorization's admission digest (`package_digest`, else `artifact_digest`) |
| `tree_digest` | the authorization's `artifact_digest`, which skrun recomputed over the directory and its read-only snapshot |
| `decision_id`, `authorization_id`, `run_id`, `attempt_id` | the authorization and the consumed attempt |
| `environment`, `tenant` | the authorization (`tenant` is `default` when the authorization has none) |
| `trace_parent` | `--trace-parent`, else `TRACEPARENT`, else a new W3C trace |
| `result` | `SUCCESS`, `FAILED`, `TIMED_OUT`, `ABORTED` (with `aborted_at` and `abort_reason` `revoked`/`quarantined`/`recheck_failed`/`recheck_unavailable`/`signal`), `DENIED` (never started) |
| `exit_code`, `timed_out`, `output_truncated`, `stdout_digest`, `stderr_digest`, `resource_usage`, `denied_actions`, `workload_identity` | observed |

Raw stdout/stderr are never in a v2 receipt. A receipt that would not satisfy the schema is not signed (`receipt.SignV2` validates first), and
nothing unsigned is written. If the skvault leases cannot be redeemed after the consume, a signed `DENIED` receipt is written.

`skrun receipt verify` verifies v2 strictly: payloadType first, exactly one signature, the key chosen by `keyid` among `--key` / `--key-file`
(a key set with `not_before`, `not_after`, `revoked`), the key valid at `finished_at`, then a strict parse (unknown and duplicate members
refused), `key_id == keyid` and every schema relation. v1 receipts (`schema_version` `1.0.0`) are still verified, with a deprecation note, for
one release. Development runs (`--policy`) and `exec --evaluation` still write v1.

Compatibility: sktrace `pkg/receipt` verifies v1 only (its struct is a field-for-field copy of v1); it must add v2 (WP9). The v1 JSON member set
is unchanged (new runtime fields are `json:"-"`). ADP does not verify skrun receipts today.

## Receipt key (decision D8)

| option | production |
|---|---|
| `--sign-key-file` | hex Ed25519 private key (64 bytes) or seed (32 bytes); the file must not be readable or writable by group/other |
| `--receipt-transit-addr`, `--receipt-transit-key` (default `skrun-receipt`), `--receipt-transit-mount` (default `transit`), `--receipt-transit-token-file` or `SKRUN_TRANSIT_TOKEN`, `--receipt-transit-ca-file` | OpenBao/Vault Transit; the same two calls as skil's `TransitSigner` and skgate's `TransitKeySigner` (`GET /v1/{mount}/keys/{key}`, `POST /v1/{mount}/sign/{key}` with the pinned `key_version`); every signature is verified locally under the pinned public key; https only (http to loopback) and no redirects |
| `SKRUN_SIGNING_KEY` | **refused** (still read for development runs) |
| none | **refused** |

A Transit key rotation needs a restart of skrun (the version is pinned) and a new entry in every verifier's key set.

**Owner-only files on every platform** (`internal/fsperm`). The receipt key file (production), the skvault lease and token files and the Transit
token file must be owner-only. On Unix that is the mode: anything for group/other (`mode & 0o077`) is refused. Windows has no mode bits (Go maps
only the read-only attribute onto them), so there the file's security descriptor is checked instead: it must be owned by, and its DACL may grant
read, write, delete, `WRITE_DAC` or `WRITE_OWNER` only to, the current user, LocalSystem or BUILTIN\Administrators. A NULL DACL or an
access-allowed ACE of a type the check does not parse is refused. The check is never skipped. The per-run private temp directory (and so the
secret files of the non-bubblewrap backends) is 0700 on Unix and gets a protected owner-only DACL on Windows.

## In-flight re-check

In production `--recheck-interval` must be between 100 ms and 5 min. `0` (which disabled the re-check) and longer intervals are refused before the
consume. SIGINT/SIGTERM abort the run with `abort_reason: signal`; the receipt is still signed and written.

## Secrets

The runtime no longer reads `SKRUN_SECRET_*`. The caller resolves secrets through a provider and passes them in `runtime.Request.Secrets`:

* production: `internal/secret.SkvaultProvider` (skvault `docs/SKRUN_PROVIDER.md`, `POST /v1/redeem` with the runner token), bound to the tree
  digest skrun computed and the authorization's run. All allowed secrets need a lease, leases for names outside `allowed_secrets` are refused, and
  any denial (`revoked`, `expired`, `uses_exhausted`, `digest_mismatch`, ...) or an unreachable skvault refuses the run. It speaks the HTTP contract
  instead of importing skvault (the repositories share contracts, not code);
* development: `secret.EnvSecretProvider` (ambient `SKRUN_SECRET_<NAME>`).

Delivery: Linux bubblewrap gets one pipe per secret as an inherited fd and copies it with `--perms 0400 --file <fd> /run/secrets/<NAME>` into a
tmpfs; the other backends write a 0400 file into the per-run 0700 temp directory (removed after the run). The process environment carries only
`SKRUN_SECRETS_DIR` and `<NAME>_FILE` (paths). `internal/runtime/secret_delivery_linux_test.go` runs a real sandbox and scans every
`/proc/<pid>/cmdline` on the host (and the sandbox processes' `environ`) while it runs.

## Tree digest

`DigestArchive` and `DigestDirectory` implement skillspec `docs/tree-digest.md` v1. The vectors are vendored from skillspec commit `6713047`
(`internal/artifact/testdata/skillspec`, pinned by sha256) and all 86 pass, with the spec's refusal codes (`artifact.RefusalCode`). One code
deviates: `tgz-pax-nul` is refused by Go's archive/tar as `invalid_archive` before skrun sees the name (`unsafe_path` in the spec; codes are
informative). Limits apply to archives (§6); a directory on disk is digested whole. An empty directory and a symlink root are now refused.
