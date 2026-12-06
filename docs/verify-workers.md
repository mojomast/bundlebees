> **SHADOW ONLY.** Production reaches this module only through
> `verify_shadow.observe`, and only when `BUNDLEBEES_VERIFY_WORKERS=shadow`.
> Shadow runs alongside the in-beat verifier, whose verdict stays authoritative.
> Comparisons and divergence alarms are written under
> `<state>/verify-workers/shadow/`, shadow failures append to `errors.jsonl`
> there, and mode `on` is refused (`mode_not_wired`).

# Verify-worker bees: parallel verification on the action queue

`bundlebees_plugin/verify_workers.py` makes per-attempt verification a
dispatchable item on the F6 coordinator action queue
(`coordinator_actions.py`, the frozen contract). Verification was the last big
serial stage of the coordinator pipeline: the tick's verifier closure ran
`verify_local.verify_and_commit` in-beat, one attempt at a time. On this lane
each queued item is claimed by its own verify-worker bee, which runs the SAME
verifier — the configured interpreter, the same test commands, the same
scanner, the same evidence contract — and returns signed evidence the
coordinator checks. Queued items verify in parallel; the coordinator consumes
evidence instead of running tests serially in-beat.

## The queue item

One action per attempt, enqueued through `enqueue_verify_action`:

```
action_key   verify:<attempt_id>     canonical, idempotent identity
action_id    verify-<attempt_id>     the same name in the queue's safe
                                     path alphabet (a colon is not a path
                                     component there); an attempt id too
                                     long for the alphabet hashes to a
                                     bounded derived id
kind         verify
workflow_ref the job's pinned protocol commit (required)
payload      the pinned verification request
```

`kind=verify` is deliberately not a lease kind, so two verify items on the
same repository never serialize against each other — parallelism across
queued items is the point. Only `merge` and `deploy` hold repo leases.

The payload pins the whole request at dispatch time:

| field | meaning |
| --- | --- |
| `attempt_id` | the attempt being verified |
| `source_rev` | the pinned base revision the lease binds to |
| `workflow_ref` | the protocol revision the job was admitted under |
| `patch`, `patch_sha256` | the exact artifact bytes and their digest |
| `declared_files` | the lease's exact file set |
| `tests`, `suite_command` | the contract's named tests and regression argv |
| `gitleaks` | the configured scanner executable |
| `job_id`, `repo` | the authorizing job and repository identity |

The lease is checked at dispatch: a request whose declared files do not match
the attempt's lease is refused (`lease_scope_mismatch`) before any worker sees
it, so an abbreviated path list can never shrink the verified scope. A replay
whose request changed is refused (`verify_request_changed`) — one attempt has
one verification request.

## The worker bee

`run_verify_action` is the bee's one-call flow; `produce_verify_evidence` and
`publish_verify_result` are its halves, split so a bee can be superseded
between producing and publishing and be refused by the fence instead of
overwriting the adopter's result.

1. Load the item; a done item replays its stored result without re-running
   anything (idempotent by `action_key`).
2. Acquire the claim through the queue: claim a queued item, adopt an expired
   claim, or reuse the fence of its own live claim from a crashed pass.
3. Run `verify_local.verify_and_commit` with the payload's pinned patch,
   declared files, base revision, tests, suite command and scanner, plus the
   bee's configured runner and sandbox policy. The frozen-contract preflight
   runs exactly when the lease declares a contract, as in the in-beat path.
4. Sign the evidence and complete the action through the queue's fenced
   `complete`.

A verifier refusal is a legitimate conclusion: it is published as the action's
negative result (`ok: false` with the verifier's own code), exactly like an
in-beat refusal.

## Signed evidence

The evidence body carries the action identity, the fence value, the owner, the
binding fields and the complete verify record; an HMAC-SHA256 signature covers
its canonical JSON, so editing any signed field invalidates the evidence.

```
schema         bundlebees.verify-evidence/1
action_id      verify-<attempt_id>
action_key     verify:<attempt_id>
fence_seq      the claim's fencing value
owner          the bee's name
attempt_id     the attempt
source_rev     the pinned base revision
workflow_ref   the protocol pin
job_id, repo   the authorizing job and repository
record         the full verify_local record
signature      HMAC-SHA256 over the canonical body
```

The signing key is supplied explicitly to `worker_key` (at least 32 bytes of
secret material). Production callers pass the provisioned key read from the
Hermes secret scope, exactly like the approval signing key; it is never read
from the environment, a config file or the coordinator state directory here.
The verify-worker bee is a host-local bee: the sandbox enforcement is the
verify runner's (see `verify_local.sandbox_runner`), and the record and commit
land in the shared coordinator state and repository the merge gate reads.

## Consumption

`accept_verify_evidence` is the coordinator's check, in order:

1. Evidence schema and signature — an unsigned or forged body is refused.
2. Action identity — the evidence must name the claimed action.
3. Binding — attempt id, source revision, workflow pin, patch pin, named
   tests, declared file set, and the lease's own file set.
4. Record contract — exactly the record checks the merge gate applies
   (`queue.job_accepted_reasons`, `integrate_job`): accepted result, full
   commit sha, branch, red evidence, regression suite, scanner result, mode.
5. Git re-proof — `verify_local.reprove_commit` re-proves the commit exists,
   parents the pinned base and carries the record's file set, without running
   any test.
6. Fenced completion — the queue's `complete` enforces the fence: a worker
   superseded by an adoption is refused with `stale_fence`, and replaying an
   already-accepted evidence is idempotent. Any other conclusion after the
   action is done is an `evidence_conflict`.

## Evidence equality contract

Worker evidence is the ordinary `verify_and_commit` record, so the merge gate
cannot tell a worker-verified attempt from an in-beat one:

* same fields — the evidence must carry exactly `RECORD_FIELDS` (the field set
  of `verify_local._record`);
* same pass/fail semantics — accepted result, red evidence, regression suite,
  commit and branch binding;
* same scanner result — the configured scanner's exit status is part of the
  contract; the verify lane always runs it.

The shadow comparator (`compare_evidence`) compares `COMPARABLE_FIELDS` and
requires exact field-set equality. `VOLATILE_FIELDS` — the execution identity,
cache counters and timestamp — are excluded from equality deliberately and by
name: they describe where and when a verification ran, not what it concluded,
and the bee is a different execution environment. They are still recorded in
every comparison so the exclusion stays visible. The `sha` comparison is
semantic when a repository is supplied: two commits are equal evidence when
both exist, parent the pinned base and carry the record's file set — committer
time makes byte equality across two runs impossible even for identical
content.

## Shadow mode and the switch

The production switch is the `BUNDLEBEES_VERIFY_WORKERS` environment variable,
resolved once before the tick by `verify_shadow.mode_from_env`. It has exactly
two available modes:

| mode | behaviour |
| --- | --- |
| `in-beat` (default when unset or empty) | the pipeline runs the serial verifier exactly as before; shadow writes nothing |
| `shadow` | both paths run on a bounded sample set; the in-beat verdict stays authoritative; every comparison is recorded; divergence alarms |

Mode `on` is refused with `mode_not_wired`: the library retains the `on` code
path for its tests, but production does not wire it. Any other value is refused
with `mode_invalid`. `SETTINGS_KEY = "verify_workers"` and `resolve_mode` are a
library helper only; the pipeline does not consult them, it reads the
environment variable.

Shadow mode never switches anything by itself:

* The sample set is bounded (`SHADOW_SAMPLE_LIMIT` per coordinator state
  directory, durable counter under `verify-workers/shadow/budget.json`).
  Beyond the bound, dispatch verifies in-beat only and records the skip
  (`budget_exhausted`) instead of silently growing the dual-run set.
* The worker path runs for real: record reuse and receipt reuse are disabled
  for the shadow run, so the comparison observes an execution rather than
  inheriting the first path's record.
* Every comparison is written to
  `verify-workers/shadow/comparisons/<attempt_id>.json`; an unequal comparison
  additionally appends to `verify-workers/shadow/alarms.jsonl` and raises the
  named `shadow_divergence` alarm. The dispatch wrapper converts the alarm
  into a payload flag while the in-beat verdict stays authoritative — shadow
  mode changes no pipeline outcome, it only measures.

Switch procedure:

1. Run with `BUNDLEBEES_VERIFY_WORKERS=shadow` until the sample set is
   exhausted with zero alarms for the workloads that matter.
2. Audit `comparisons/` directly: field-set equality and no semantic
   divergences, `worker_refusal` absent.
3. Shadow stays enabled until the sample set is clean, and `on` is unavailable
   on purpose: setting `BUNDLEBEES_VERIFY_WORKERS=on` is refused with
   `mode_not_wired`. Keep monitoring `shadow_alarms_present`; any residual
   alarm is a named, durable record that must be explained before it is
   removed by hand.
4. Rollback is setting `BUNDLEBEES_VERIFY_WORKERS=in-beat` (or unsetting it);
   records already consumed remain valid evidence (the queue and the record
   contract do not change with the mode).

## Wiring point

The lane is additive and self-contained, and the wiring has landed in
`job_cli.py`: the mode is resolved once, where the verifier closure is built
and before the tick, with `verify_shadow.mode_from_env()`. After a successful
in-beat `verify_local.verify_and_commit`, and only in shadow mode, the closure
passes the verdict through `verify_shadow.observe`; `observe` dispatches the
worker lane with that already-computed verdict as its authoritative answer and
always returns the same verdict. The in-beat verdict stays authoritative, and
in any other mode the closure returns it directly, so the default (`in-beat`)
keeps the pipeline exactly as it is.

## Applying the worker patch onto a moved head

`hermes bundlebees verify` (the CLI verifier, `bundlebees_plugin/cli.py`)
applies the worker patch to the checked-out feature branch before any test
runs. The patch was made at the brief's `source_rev`, but the feature head may
have moved since, typically because the base was merged into it. So:

* the patch is applied directly when `git apply --check` accepts it
  (`evidence.apply` is `direct`, unchanged from before);
* otherwise it is applied by **three-way merge**, file by file
  (`evidence.apply` is `three_way`): each file the patch touches is read as it
  is at `source_rev` (`git ls-tree`/`git cat-file`, which write nothing), the
  patch is applied to those copies in a private scratch directory, and each
  result is merged with the head's file by `git merge-file`. No worktree,
  commit, index entry or object is created in the verifier's repository and no
  hook runs, so unscanned worker content never reaches its object store before
  the secret scan;
* the feature worktree is written only once every file has merged cleanly. A
  conflict is refused with `patch_failed` and leaves the worktree exactly at the
  head (same commit, clean index and status, no conflict markers). A file that
  cannot be read at `source_rev` is refused as `git_failed`, never treated as
  absent, and a symbolic link is refused rather than merged. A failure to remove
  the scratch directory is refused as `scratch_cleanup_failed`, even when the
  apply had already failed, and the worktree is restored;
* on either apply path, a patch that writes a file the repository ignores is
  refused and every patched path is put back as it was, because the scope,
  secret and test checks work from the changed-file list and could not see it.
  Every rollback attempts every path and then re-checks that HEAD, index and
  worktree are the head again, or fails as `rollback_failed` naming what it
  could not restore. A failure to enumerate or read the result after an apply
  is inside the same rollback boundary;
* files are replaced by atomic rename, never written in place, so a hard link
  elsewhere to an old file is not changed; a patched path under a symbolic-link
  parent is refused before anything is read or written, in scratch and in the
  worktree; the scratch directory is removed on every exit, interruption
  included, and when its removal and the restore both fail, both are reported;
* only the patch's own files are counted, against `HEAD`. Files the base merge
  already committed on the head are neither reported nor counted.

Every other guarantee is unchanged: the scope check before any apply, the
secret scan, sandboxed tests, and a push of the feature branch only.

## Prior art and rejected alternatives

Gutting the signed-evidence fixtures to plain strings, or deleting the
signature and MAC assertions, to satisfy a credential scanner was rejected: it
would weaken the very evidence-equality contract the acceptance criteria pin.
Synthetic digest-shaped fixture values are built inertly instead (runs of one
repeated letter), so format assertions hold while no scanner rule fires.

Sibling-lane pitfalls honored here: dispatch refuses abbreviated lease paths
(`lease_scope_mismatch` at enqueue, before any worker runs); no test pins
documentation prose byte-for-byte; and no credential-shaped assignment prose
appears in this document or its tests.
