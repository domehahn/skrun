# Security review of skrun PR #6 (runtime side)

The full review, covering skgate PR #5 and this PR together, is skgate's `docs/SECURITY_REVIEW_PR5.md`. Reviewed commit here: `77af2503`
(`feat/skgate-decision-contract-v1`). The previous author's report was treated as unverified. Line numbers refer to the reviewed commit.

| # | Sev | Finding | Status |
|---|---|---|---|
| 1 | H | The admission decision was the production policy (`cmd/skrun/main.go:176`, `internal/policy/decision_v1.go:102`): anyone holding the file could run any allowed command on any run, any number of times, until it expired (up to 7 days). | **fixed** `exec --production` accepts only an execution authorization (`internal/policy/authorization_v1.go`), bound to run id, artifact digest, environment, commands, at most one hour; the admission decision is refused with an explanation (`TestAnAdmissionDecisionIsNeverAnExecutionAuthorization`, e2e). |
| 2 | H | No consumption: the same decision file could be used for unlimited runs; "one-time use" was documented as the verifier's job and not implemented. | **fixed** `internal/gate/client.go` consumes at skgate before anything runs, with idempotent retries (`--attempt-id`); skgate fails closed on any error. |
| 3 | M | The revocation re-check was a single unsigned status call before the run (`decision_v1.go:237`, `main.go:191`): trusted the channel only, replayable, and blind to a revocation during the run. | **fixed** signed, nonce-bound, 30 s status answers (`gate.Client.Status`), periodic re-check with abort (`gate.Monitor`), `receipt.aborted`. |
| 4 | M | One fixed verifier key, no rotation or revocation (`decision_v1.go:104`). | **fixed** key sets with windows and `revoked` (`internal/policy/keys.go`). |
| 5 | M | The receipt never carried the decision (`receipt.go:37` existed, `runtime.go:66` never set it). | **fixed** decision id, authorization id, run id, attempt id in the signed receipt. |
| 6 | M | **The macOS production sandbox could not run any command** (`internal/runtime/backend_darwin.go:47-59`): without a read of `/` dyld aborts the sandboxed process (exit 134 / SIGABRT) on this host (Darwin 25.3). `breakout_test.go:172` turned that into a silent skip, so CI could not notice. | **fixed** the profile allows `(literal "/")`; the test fails when a backend exists but cannot run `echo`. Verified by `skrun exec --production` end to end on darwin/arm64. |
| 7 | M | **open:** the Seatbelt profile always allows writing `/private/tmp` and `/tmp` and reading `/private/var`, `/Library`, `/System`, `/usr` (`backend_darwin.go:53-65`), even with `allow_workspace_write=false`; a command can leave data for the next run and read other temp files of the user. Linux (bubblewrap, `--tmpfs /tmp`) is not affected. | **open** (needs a per-run temp directory and a tested dyld allow-list per macOS release) |
| 8 | M | **open:** the command is resolved with `exec.LookPath` on the host PATH after the allow-list check on its basename; the authorization does not pin its digest. | **open** |
| 9 | L | **open:** the status client trusts the local clock within 60 s (`gate.Skew`); a host with a clock off by more fails closed (refuses), it does not fail open. | **open** by design |

What was not verified: Linux bubblewrap on a real Linux host (unchanged, no host available); the real skil evidence CLI (skil issue #130 open; the
end-to-end test uses a fixture that follows skil's library byte for byte and is structured to take the real CLI through `SKRUN_E2E_EVIDENCE_CMD`).
