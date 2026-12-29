# Completing Tim's Software Factory

## Current state — 2026-11-27

This section supersedes the continuation boundaries below, which are kept as
history. Bonus Library remains the acceptance project.

### The build loop (owner-run, live)

`scripts/run_owner_attempt.py` runs one bounded attempt, or a batch, for one
task contract in `factory/projects/<task>/task.json`:

1. **Prepare** (`prepare_development_attempt.py`): pins the Factory commit, the
   contract digest (with reviewed lessons from `factory/lessons.json`), the
   private source manifest, the check image, the models and the stage caps into
   a single-use approval valid for at most 24 hours. No call is made.
2. **Build**: the OpenAI builder (`factory/models.json`; default `gpt-5.6-sol`,
   cheaper `gpt-6.1-terra` per task) returns one complete proposal of anchored
   edits within the task's allowed paths.
3. **Check**: the proposal runs in a network-disabled Docker sandbox against the
   repository's own gates (Next typegen, `tsc --noEmit`, ESLint) and the node
   tests, including the Factory-owned acceptance tests the builder cannot edit.
4. **Review**: only a proposal that passed its checks is reviewed against the
   specification. With `"reviewer_model"` in the contract, the reviewer is the
   independent Anthropic `claude-opus-5-5` (see below); older contracts use a
   separate OpenAI reviewer adapter.
5. **Repair**: a rejection or failed check allows up to two bounded repair
   rounds, each a new builder proposal plus review, bound to the rejected result.
6. **Publish** (`publish_approved_attempt.py`, `--publish-approved`): an approved
   attempt is pushed to a new `factory/<attempt>` branch only. The delivery commit
   carries a `Factory-Stages:` line (each stage's provider, model, outcome and
   cost) and `Factory-Total-USD:`; `scripts/delivery_ledger.py --repo <clone>`
   rebuilds the delivery record from merged history. The owner run then opens the
   pull request itself with the owner's own GitHub login (from Git's credential
   helper), falling back to the compare link when no login is available. The owner opens,
   reviews and merges the pull request; nothing merges or deploys automatically.

Every stage is journalled before any provider call and is never retried; an
uncertain outcome stops the batch for reconciliation and counts at its cap.
Repair drafts (`dev-results/repair-drafts/`) propose contract or lesson fixes for
unapproved attempts. Through 2026-11-13: 45 attempts, 20 approved, US$4.95.

### Budget caps

| Input class | Request cap | Builder / reviewer cap per round | Per attempt (3 rounds) |
| --- | --- | --- | --- |
| standard | 42,020 B | US$0.50 / US$0.25 | US$2.25 |
| large (`"input_class": "large"`) | 96,000 B | US$0.75 / US$0.50 | US$3.75 |

Caps are sized for the US$4.00 / US$20.00 per-million-token ceiling that every
approved model must stay under, so a cheaper model only lowers real spend. The
owner states the checked prices on each run; a price above the approved maximum
is refused. A batch has its own `--max-total-usd` limit.

### Independent reviewer

`anthropic_provider.py` reviews through one bounded Anthropic Messages request
(fixed route `api.anthropic.com/v1/messages`, structured output, no tools, no
cache writes, no SDK retry). `DevelopmentProviderSession` refuses a reviewer
from the builder's provider family, and the approval pins the reviewer model and
its separate key (`FACTORY_ANTHROPIC_API_KEY`). Reviewer prices are given with
`--reviewer-input-price` and `--reviewer-output-price`. First live use:
reading-time-004 (2026-11-27), approved and merged as bonus-library#56.

**Google QA after the Inspector.** With `"qa_model"` (approved list
`qa_reviewers` in `factory/models.json`; `gemini-3.8-flash`), a Google reviewer
(`google_review_provider.py`, fixed `generativelanguage.googleapis.com` route,
structured JSON, no tools or cached content, no retry) assesses the same review
turn only after the Inspector approves. Both must approve; a QA rejection
returns its findings to the repair round. The session requires three distinct
provider families (OpenAI builder, Anthropic Inspector, Google QA). QA has its
own pinned cap (equal to the reviewer cap), key `FACTORY_GOOGLE_API_KEY` and
prices (`--qa-input-price`, `--qa-output-price`); a standard attempt's total
becomes US$3.00 and a large one US$5.25. Generated tasks use both reviewers.
First live use: title-meter-001 (2026-11-29), with OpenAI builder, Anthropic Inspector and Google QA all approving, US$0.075, merged as bonus-library#58. Google keys may use the classic `AIza` or the newer `AQ.` format.

### From idea to ordered tasks

- `task_intake.py` / `scripts/task_intake.py draft` compiles a short idea
  (objective, requirements, allowed paths, criteria) into a task contract and a
  generated node:test acceptance file, recorded as `PENDING_APPROVAL`.
  `approve` accepts only the owner's exact phrase binding the contract digest,
  then writes the task. Prepare refuses generated tasks not approved in that
  exact form. Criteria are `exports`, `returns`, `source_contains` and
  `source_excludes`. `scripts/draft_idea.py --request "<plain English>"` turns
  the owner's own words into that idea with one bounded model call
  (`idea_drafting` workload, cap US$0.25; the model sees file paths and
  sizes, not contents), validates and pins it, and drafts it as
  PENDING_APPROVAL. Drafted ideas never change the schema. An idea may change the schema only with
  `"schema_migration": true` and the migration's exact text in
  `reference_files`; the generated test checks its SHA-256, and the owner
  applies the SQL in Supabase before release. An idea's `reference_paths` are shown to the
  builder as read-only context: they are not required changes, and the
  generated test fails if one changes (the pipeline pins each one's SHA-256 at
  the drafted commit).
- `task_plan.py` estimates each idea's largest request with the task-fit
  calibration, chooses the input class, splits an idea that fits neither
  (library modules first, wiring last) and orders tasks topologically; tasks
  sharing a file are sequenced. `next_ready` releases a task only after its
  dependencies have merged, pinned to the new main commit and manifest.
- `scripts/feature_pipeline.py advance --feature <id> --repo <clone>` runs that
  loop: it fetches main, treats a task as merged once its Factory-owned
  acceptance test is on main, and drafts every newly ready task pinned to the
  current commit and manifest as PENDING_APPROVAL, printing each approval
  phrase. It never approves, runs or spends.

### Unattended runs (prepared, switched off)

`scripts/unattended_runner.py check` reports readiness and the owner action for
each gap without reading secrets. `run`, invoked by a timer, does nothing unless
the owner's `unattended-activation.json` exists, is unexpired (at most 31 days)
and names the tasks and a daily budget. Keys come from the environment or exact
AWS Secrets Manager secrets, never a prompt (`run_owner_attempt.py
--non-interactive`). A lock stops overlapping runs and a ledger enforces the
daily cap. The older AWS controller and EventBridge schedule remain DISABLED;
they cannot run the Docker check sandbox, so the unattended host is a machine
or container with Docker.

### Audited release

`scripts/release_bonus_library.py` replaces the CloudShell budget update, the
Vercel activation setting and the deploy with one idempotent run. It requires
`Release <sha> to production`, the SHA at the tip of main, and confirmation of
every migration added since the last release (the owner applies SQL). Every
run, `--dry-run` included, writes a write-once audit record (time, branch, SHA,
previous release, reviewer verdicts, budget record, step outcomes) chained to
the previous one by digest. First use: the owner's dry run and release of
`14fa13a` from AWS CloudShell on 2026-11-29 (deployment
`dpl_HsZD4tKXjRLZvuhCZ3FHcd8ScK9X`, owner live check passed).

### Release from phone

`.github/workflows/bonus-library-release.yml` runs the same script from a GitHub
comment, so a release needs no PC or CloudShell. The owner (user id 214414801
only) comments on any issue or pull request here:

1. `Release plan`: read-only. The reply names main's tip, the release in
   production, the Factory verdicts, each database change to apply in Supabase
   first, and the exact text to comment.
2. That text (`Release <sha> to production`, plus `Migrations applied: ...`
   when there are new migrations): runs `release_bonus_library.py` with every
   gate above. The reply gives the outcome; the audit record is pushed, never
   overwritten, to the `factory-release-audit` branch (a new digest chain; the
   2026-11-29 CloudShell records stay in CloudShell).

One-time owner setup (no long-lived AWS keys):

1. AWS CloudShell: `aws cloudformation deploy --region ca-central-1
   --stack-name tims-factory-bonus-library-release --capabilities
   CAPABILITY_NAMED_IAM --template-file
   infra/roles/bonus-library-release.cloudformation.json`. The role can only
   read and update the AI-cover budget record, and only from this workflow,
   on main, in the `bonus-library-release` environment, triggered by the owner.
2. GitHub > Settings > Environments > New environment
   `bonus-library-release`, deployment branches: `main` only. Add variable
   `BONUS_LIBRARY_RELEASE_ROLE_ARN` (the stack output) and secrets
   `BONUS_LIBRARY_VERCEL_TOKEN` (team-scoped Vercel token) and
   `BONUS_LIBRARY_READ_TOKEN` (fine-grained, bonus-library, Contents: read).

### Owner actions still required

1. All three provider keys are in use (OpenAI, Anthropic since 2026-11-27,
   Google since 2026-11-29); for unattended runs store them as secrets.
2. An unattended host with Docker and the runner root, then the activation
   record; until then runs stay owner-started.
3. For each release: a short-lived `VERCEL_TOKEN` and a read-only GitHub token
   in CloudShell (the 2026-11-29 tokens expire on 2026-12-05).


## Current continuation boundary — 2026-10-06

Handoff 004 completed the bounded OpenAI Builder, Anthropic Inspector and
Google QA chain with accepted reviews and 17 independently executed Linux
tests. The retained audit is documented in `docs/handoff-004-completed-evidence.md`.
That run grants no authoritative state progression or unattended release authority.
All consumed attempts remain non-reusable. The interruption shutdown command
blocks new invocations without claiming to cancel work already running.

The deployment-owned Inspector/QA adapter now validates exact review semantics
and independently pinned test artifacts; see `docs/bound-review-verdicts.md`.
It is not yet wired into a live controller. Fresh task scope, immutable pins,
trusted test execution and a bounded integrated deployment remain necessary.

### Historical preparation boundary — 2026-10-05

The owner has confirmed a separate US$0.75 ceiling for
`authenticated-handoff-001`: one US$0.25 attempt each for OpenAI Builder,
Anthropic Inspector and Google QA, without retries. The pinned contract,
baseline and budget record are preparation evidence, not executable allowances.
Fresh packets and provider codecs bind that task and exact candidate; a
read-only three-key receipt verifier also requires accepted reviews and an
independently verified test result. It grants no Factory state authority.
`Handoff001AttemptStore` uses a separate fixed table and permanent role rows;
the inherited atomic claim/completion logic preserves the old pilot rows.
No new table, live adapter, signed allowance or runtime deployment is installed
by these library changes. Exact-request pricing, isolated role publication,
fresh signer trust and controller integration remain prerequisites to the
new paid run. Do not use historical unsigned responses as new signed results.

The disabled handoff workflow now verifies signed predecessors before claiming
the next permanent attempt, binds complete-request rate qualifications to owner
allowances, sends once through fixed HTTPS routes and signs only the observed
provider output. Signing/completion failures retain the bounded response for
reconciliation and cannot release the hold or repeat the call. Its signed result
still requires controller verification and real test evidence. No deployed
entrypoint invokes this workflow yet. The QA trust renewal preserves its existing
identity/key and expires 24 hours after the recorded public-key observation;
it neither reopens old allowances nor authorizes standalone signing.

Pilot 002's owner-merged acceptance artifact is a completed fixture, not proof
of unattended Factory operation. PR397/398 added a read-only worker/attempt
observer and offline operator page. The retained observation is
`factory/evidence/pilot-002-operator-status-2026-10-05.json`: seven disabled
workers, seven non-reusable attempts, PAUSED v0 with no active leases. Its
US$1.75 reservation total is not an invoice or permission to spend again.

PR399/400 hardened authoritative state persistence and reads. The synthetic
DynamoDB canary proved exact-state persistence and atomic rejection of missing
or changed prior records. See `docs/state-exact-persistence.md` and its evidence.
The stricter reader was also exercised against the existing pilot and synthetic
canary from merged source `a20d4ca6917a51103fdbdad444adf7d8bf1e3391`.

An attempted preparation with the original disabled-controller deployment tool
stopped before upload or change-set creation. The deployed stack has subsequent
QA/security versions and the disabled `pilot002_bootstrap.handler`, so restoring
the original template would overwrite later work. Existing runtime deployments
have not received these library changes. Do not relax template equality merely
to force that deployment through.

Review progression now requires a deployment-owned `review_validator` returning
the boolean `True`, in addition to authentic signatures and exact dispatch
binding. A signature establishes origin and integrity; it does not establish an
ACCEPTED verdict or passing tests. The default blocks specification review,
Inspector, QA and security review progression. A future adapter must validate
the role's exact output schema, acceptance semantics and required test evidence;
agent/job input must never select or supply the validator. Validator errors stop
without state writes, evidence consumption or another provider call.

Remaining operation work requires a fresh bounded task/allowance, authenticated
provider adapters with semantic validators, current immutable deployment and job
pins, and an integrated run. Historical unsigned captures cannot be promoted
into authoritative receipts. Previous provider allowances remain consumed.

The priority is a reusable autonomous software delivery service. Bonus Library
is the acceptance project; further product features should serve a named Factory
milestone. AI-generated product descriptions are not Factory worker calls.

## Current evidence, 2026-09-22

- Cloud identities, authoritative DynamoDB state, immutable release storage and
  rollback were verified: `factory/evidence/controller-deployment-2026-09-13.json`,
  `aws-bootstrap-2026-09-13.json` and `aws-rollback-drill-2026-09-13.json`.
- The original Planner → Builder → independent Inspector pilot shipped and
  recovered an artifact. It retired with an explicit budget-history exception;
  replacement cumulative budget controls passed live verification. See
  `factory/evidence/pilot-closeout-2026-09-17.json`.
- Runtime sandbox, bounded repair and liveness components exist. Their presence
  does not prove a continuously operating end-to-end worker.
- `.github/workflows/controller-runtime.yml` provides bounded manual verification
  modes, not a reusable scheduler. The retired pilot must not be reactivated by changing
  its status labels. Bonus Library's contract still denies operational role
  activation, even though the product itself is live.

## Completion milestones

| Milestone | Completion evidence | Status |
| --- | --- | --- |
| Durable dispatch | One claim under contention; crash cannot duplicate a provider call; paused/stale work rejected | Signed-scope and claim mechanics verified live in run 35663169496; integrated worker proof below |
| Cloud worker | Approved task intake → claimed job → independently identified role → persisted result, survives worker restart | Worker integration verified live in run 35673170867; real adapters (OpenAI builder, Anthropic reviewer, Google QA) run every 3 hours under the cloud activation record (bonus-library #79, #80); any project registered in `factory/runner/projects/` is cloned, drafted, built in its own check profile, published and auto-merged; second-project (factory-test-app) live run pending |
| Automatic progression | Planner → Builder → Inspector → QA/security; bounded repairs; exact source/evidence binding; cumulative budget before every call | Planner: the owner comments `Idea for <project>: …` and one capped drafting call (US$0.25, reserved in the shared ledger first) opens a drafts PR (`factory-planner`), live: idea comment → factory-test-app #2 merged by the Factory (runs 52184720047, 52185560075). Project-level approval: one `Approve plan <feature> <code>` phrase binds a feature file, its `budget_usd` and attempt limit; the cloud runner then drafts and runs each ready task under the plan (no per-task phrase or merge), holding tasks at the plan budget or attempt limit (`scripts/plan_approval.py`), live: plan `factory-test-app-reverse-word-order` → factory-test-app #3 merged by the Factory (run 52409123619, US$0.022). One-comment approval: the `Approve plan` comment also squash-merges that plan's drafts PR, pinned to the approval commit and only when it changes nothing but that plan's files (`scripts/approval_merge.py`, owner's narrow `FACTORY_APPROVAL_MERGE_TOKEN`; without it the owner merges). `Plan for <project>: <goal>`: one capped call (US$0.75) drafts 1-6 ordered tasks as one plan; a database step is the first task, its exact SQL shown on the drafts PR and applied by the owner in Supabase (drafted SQL never drops, deletes or weakens row-level security). A plan task reads (never changes) the source files its dependencies created, and runs at most its plan's remaining attempts; after the owner merges a Factory fix, a held task gets fresh attempts inside the same plan budget. When every task of a plan has merged, the runner comments once on the plan's pull request: what merged, its cost, the database changes and how to release (it never releases). Each npm project (any `nextjs-typescript` project, Bonus Library included) gets its own offline dependency image per run, built from its own main's package-lock.json and tagged by the lockfile's SHA-256; a project without one fails closed. Onboarding: the owner's `Add project <owner>/<repo>` comment looks up the repository id, picks the check profile from its package.json and opens a pull request adding the project record; the owner grants repository access and merges. Releases for other projects: `Release plan for <project>` then the exact `Release <project> <sha> to production` deploys that commit to the one Vercel project linked to the registered repository id, with the same gates (tip of main, named migrations, APPROVE verdicts) and write-once audit records; rollback likewise. Chain runs: a cloud run that merged work starts the next run at once, so dependent plan tasks follow without waiting for the 3-hourly schedule. Separate security gate pending |
| Owner controls | Visible queue, progress, spend, failure reason; pause/stop/resume; clear release request | Owner comments `Factory status` (queue, spend against caps, review backlog, latest outcomes and failure codes), `Pause factory` / `Resume factory` (fail-closed control record on the `factory-owner-controls` branch, read by the cloud runner before any check or spend) `Release plan` / `Rollback plan`, and the activation record's `auto_merge` switch (`scripts/auto_merge.py` squash-merges a Factory PR into bonus-library main only at its exact published commit, after independent review, QA, sandbox tests and green CI; production still needs the owner's release phrase) (owner-only audited rollback to an earlier audited release: fresh production build, SQL never reverted); status, pause and resume verified live |
| Acceptance and operation | Approved project runs with chat closed, two-worker contention and crash/pause tests, release authorization and rollback | Chat-closed run delivered and released claim-rotation-control2 (bonus-library #80, US$0.077); pause/resume, release and rollback used live; `factory-runner-drill` (manual, no spend) proves two-worker contention and crash/restart against a real state branch, with crashed batches held by a durable in-flight marker until the owner reconciles; live drill run 52120540084 passed all 10 checks; done |

Tim remains the sole production release authority and can intervene at any time.
Routine work within an approved task should advance without repeated “proceed”.
A task that reaches a budget, permission, scope or uncertain-outcome boundary
stops with a concrete reason; it does not silently acquire new authority.

## First implementation: durable dispatch ledger

`src/factory_state/dispatch.py` stores a dispatch under the existing task partition.
It requires a persisted, active role lease and the exact current state payload
and version. The record binds the source commit, contract digest and input digest.
A task lease can name only one job, even when a worker changes its input or commit.

The worker sequence is:

1. Load authoritative state and validate the current owner-approved project
   contract, activation, role identity and configured time limits.
2. Enqueue the role request conditionally; on a duplicate or lost response,
   read the same lease record and reject changed bindings.
3. Claim READY → STARTED with a conditional transaction that rechecks state.
   Only the successful claimant may attempt external dispatch.
4. Before every model call, atomically reserve the existing cumulative budget
   and attempt allowance. The ledger itself grants no spending authorization.
5. Record the result receipt digest under that worker's claim. The controller
   separately verifies signed evidence and uses the existing state machine to
   advance; receipt storage is never approval.

A restart can read READY work and claim it. STARTED without a receipt is an
**unknown external outcome**: reconcile against the external job's stable ID or
escalate. Never expire/reclaim that record and blindly invoke the provider again.
A late receipt after pause is retained for audit but cannot resume the task.
Production release roles are excluded from this generic dispatcher and must use
`release_control.py` and Tim's exact-commit authorization.

This change does not deploy a worker, grant IAM rights, enable schedules, activate
roles, change project contracts, or spend provider budget. Next: a model-free
DynamoDB contention/crash canary, then a concrete bounded cloud-worker activation
proposal with its own task allowance. The Bonus Library description test's US$1
allowance must not be reused as Factory agent funding.

## Objective enforcement at dispatch

Tim's Software Factory has always been the deliverable. Bonus Library is only a
replaceable test fixture; feature shipping there does not itself count as Factory
progress. This rule also applies to manual work directed through chat.

Every proposed task must name an unfinished Factory capability, the evidence it
will produce, and a stop criterion. A reviewer must examine that connection, not
accept a capability label as proof. Examples:

- Proving independent Builder/Inspector identities on a bounded test change is
  relevant to Factory autonomy.
- Polishing a Bonus Library cover, marketing description or product workflow is
  out of scope unless a concrete unfinished Factory acceptance test requires it.
- Once the required evidence is accepted, mark the capability complete; a generic
  “proceed” does not authorize extending the fixture or reopening that capability.

The dispatch ledger now requires two persisted scope records in the same atomic
transaction as enqueue and claim:

1. `FACTORY#<factory>#TASK#SCOPE#OBJECTIVE#<objective>` / `CAPABILITY#<capability>` with
   `status=OPEN`, `owner_identity=tim_brydges`, and the exact `contract_digest`.
2. The task partition's `SCOPE#<lease>` record with `status=ACCEPTED`, the exact
   serialized dispatch `binding`, a `review_evidence_digest`, and an independently
   authenticated `independent_inspector_service` or `product_spec_reviewer_service`
   identity different from the executing lease identity.

Missing, closed, changed-contract, withdrawn-review and mismatched-input records
fail the transaction. A capability closed after enqueue blocks a later claim.
Scope identities are immutable parts of the request binding; changing them cannot
create another job under the same lease. Existing queued requests without scope
fields need fresh review, not an automatic default or migration approval.

These rows are trusted controller records, not agent-supplied approval flags.
Before live use, the controller adapter must validate owner authorization and
signed independent review evidence before writing them, restrict agents from
writing them, and bind capability completion to accepted evidence. The signed writer below supplies signature verification; production signer
enrollment and authenticated adapters remain prerequisites. The consumer gate
fails closed when required records are absent.

Closure blocks future claims; it cannot undo an external operation already
started. The worker must recheck activation before external effects and reconcile
in-flight jobs under the existing pause/termination policy. Budget reservation,
role activation, source review, and Tim's release authorization remain separate.

Progress reports must state the Factory capability, evidence, remaining blocker,
and next action. Count accepted capabilities, not product features or commits.

## Signed scope writer and model-free cloud verification

`SignedScopeStore` verifies canonical JSON with Ed25519 signatures using OpenSSL
before writing immutable capability and task-review records. Trusted public keys
come from controller configuration, never job input. Binding, rationale, evidence
and stop criteria, signer separation, freshness and replay are checked. Dispatch
also checks persisted approval expiry atomically at enqueue and claim.

The reserved objective namespace is under `TASK#SCOPE#OBJECTIVE#`; a normal task
identifier cannot contain `#`. This fits the controller's existing IAM partition
allowlist without adding cloud rights. The earlier unactivated objective prefix
is superseded; no production data migration is needed.

The `controller-runtime` workflow has a Tim-only `scope-canary` mode on main.
Its session policy confines writes to two run-specific fixture partitions and
explicitly denies Bedrock. It uses ephemeral synthetic owner/reviewer keys to
verify signature mechanics, missing/replayed/tampered approvals, closure after
queueing, duplicate claims and idempotent receipts. It closes the capability and
pauses the fixture at completion; it never deletes evidence.

Synthetic signatures are NOT proof of actual independent agent review, owner
key enrollment, or a continuously running worker. Production key provisioning,
authenticated signing adapters and worker integration remain required. The
canary is model-free and creates no production deployment. Unexpected failures
abort rather than being counted as successful conditional rejection.

### Live verification — 2026-09-21

PR112 merged as `94e9ca52859fb07b21879a1bba9353e7898e5f09`.
[Controller run 35663169496](https://github.com/timbrydges/timscodefactory/actions/runs/35663169496)
succeeded against AWS DynamoDB with all 12 signed-scope and dispatch checks.
The run made zero model calls and zero production deployments, then closed its
capability and paused its task. Durable evidence is in
`factory/evidence/scope-dispatch-canary-2026-09-21.json`.

This closes live verification of the signed-record dispatch mechanics. It does
not close autonomous operation: production signer enrollment, authenticated
review adapters, and the continuously running worker remain unfinished. The next
Factory capability is connecting those real identities and worker execution to
these verified gates. Bonus Library remains only a test project.

## Bounded worker integration — 2026-09-22

`DispatchWorker` consumes an existing READY record under an authenticated
controller adapter. It checks exact deployed source and actual input/contract
bytes, reverifies retained scope signatures using current trusted keys, checks
role activation, claims once, and requires the adapter to reserve its cumulative
budget before execution. It rechecks activation, signatures, state and scope
before calling the role adapter. It verifies a role-signed result bound to the
exact dispatch and output bytes, then atomically stores payload, signature,
output and receipt. It never advances a gate or dispatches a release.

A restarted worker returns the existing receipt or NEEDS_RECONCILIATION for
STARTED work; neither repeats the external call. A claim error is propagated,
not assumed to be a safe retry. Invalid/expired result signatures leave STARTED
for reconciliation. Late valid results remain audit records and cannot resume a
paused task. The role adapter must also enforce pause, credential and budget
checks at each external effect; a database guard cannot make a remote call atomic.

Scope records now retain signatures. Earlier rows without signatures are denied
by the worker; they require new reviewed leases/records, not an unsigned fallback.
`scope-signers.json` now contains the four live-verified public keys approved by
Tim on 2026-09-22. Their initial enrollment expires on 2026-12-21 UTC. `load_trusted_signers` validates exact Ed25519 material,
fingerprints, distinct keys, enrollment-commit references, activation windows and
revocation. The path is controller deployment configuration, never task input.
The enrollment commit must actually be reviewed for identity/key custody; a hash
shaped string alone is not proof. Private keys must stay with their respective
owner/role signer, outside the controller and repository.

`worker-canary` exercises deterministic fixture execution, signed result
retention, completed-work restart, lost response, wrong signer, revoked reviewer,
and pause after reservation against the same two isolated AWS partitions. All
signers are synthetic. It neither enrolls real identities nor enables a scheduler.

### Remaining activation inputs

- Public-key enrollment is complete for the four isolated KMS roles. Preserve
  their custody boundary when deploying role services and propagate registry
  revocations to those deployments. GitHub App IDs alone are not signing proof.
- Deploy authenticated executor/reviewer transports. A Python identity property
  is not authentication; the controller must not run untrusted agent code in its
  own process or expose its DynamoDB credentials to a role.
- Approve a fresh bounded Factory operating contract and provider allowance;
  the retired pilot and Bonus Library description allowance do not authorize it.
- Wire the scheduler/intake and result-to-state evidence adapter, then verify a
  complete independently reviewed run while chat is closed.

### Live worker evidence

[Run 35673170867](https://github.com/timbrydges/timscodefactory/actions/runs/35673170867)
passed all eight worker checks at source
`0fdad0d528eb577e611abfd4ec5f2846e2cc3c9f`. Safe evidence is retained in
`factory/evidence/worker-integration-2026-09-22.json`. The initial import failure
was corrected with the existing hash-locked runtime dependencies. Local validation
passed 450 tests; PR CI also passed the real Docker and HTTP/TLS broker checks.

The proven milestone is bounded dispatch-to-signed-result worker mechanics in
AWS, including restart, lost response, signer revocation and pause enforcement.
Real identity custody was subsequently verified in PR #119. Remote role execution
and unattended scheduling remain unfinished. No model calls or production
deployments occurred during the worker verification.

### Real signer deployment and enrollment — 2026-09-22

The four-role KMS deployment and real signing adapter are prepared in
`docs/FACTORY_SIGNING_DEPLOYMENT.md`. The deployment adds four independently
permissioned, non-exportable Ed25519 keys with separate GitHub OIDC workflows.
Tim approved the new US$4/month key-storage charge plus metered requests on
2026-09-22; see the signing deployment authorization audit.
Tim deployed the stack and all four identity workflows passed: four valid
signatures and twelve cross-role signing denials. PR #119 retains public proof
and artifact digests. The canary switch is confirmed false.

Tim then approved enrollment of those exact keys. The public-key registry and
exact KMS ARN bindings now reference verified evidence commit
`1fb5b37106bdf2a29defa0d95d0bc657dfcc9ab5`, with a 90-day validity window.
`EnrolledKmsReceiptSigner` connects role-side signing to that registry and rejects
revoked, expired, disabled or mismatched enrollment before signing. This completes
key enrollment and the signing configuration boundary; it does not deploy
remote AI role services or prove autonomous operation.


### Cloud role transport implemented — 2026-09-22

`LambdaRoleExecutor` and `RoleExecutionService` now implement the controller-to-role
boundary, including exact function versions, bounded synchronous responses,
role-side durable claims, signed results and duplicate/lost-response handling.
All three roles pass the local integration checks with simulated AWS and real
signatures. The model-free `transport_canary` was then deployed from
`4faff65894a2d95286f3d657e84972ff37a09b03` and verified for all three exact
version `:2` functions: signed responses, identical replay and durable `COMPLETE`
records passed with zero model calls. Concrete model backends and autonomous
scheduling remain disabled. See `docs/FACTORY_CLOUD_ROLES.md`.


### Role deployment package prepared — 2026-09-22

The three Lambda identity-probe packages, separate execution-table IAM boundary,
exact signing-role trust update and owner CloudShell preparation/execution/verification
scripts are prepared. Operational backend calls remain disabled. The agent AWS
browser is unavailable; no Lambda deployment is claimed without the resulting
cloud evidence. Details: `docs/FACTORY_CLOUD_ROLES.md`.

### Signed-result progression adapter — 2026-09-22

`SignedResultProgressor` closes the controller-side result-to-state gap. It reads
only a retained `RECEIPT_RECORDED` dispatch, revalidates the exact payload,
output digest, role signature and still-active signed owner/reviewer scope, then
persists one evidence-backed state transition through the authoritative state
store. Replays return the already-consumed evidence without another write.

The deterministic map covers Specification through Security Review and stops at
`RELEASE_READY`. It cannot issue leases, create approvals, invoke roles, retry an
unknown outcome, enable scheduling or dispatch production. Automatic intake,
next-role lease creation and the unattended scheduler remain separate work.

### Authenticated automatic intake — 2026-09-22

`AuthenticatedIntakeService` prepares a deterministic next-role lease and exact
dispatch binding for isolated owner and reviewer signatures. Activation verifies
both signatures before mutation, persists the lease, stores immutable scope and
queues one request. Re-entry after any completed boundary reuses the exact lease,
scope and queue instead of creating duplicate work.

Role selection is fixed by the current Factory stage. The service cannot create
signatures, choose an arbitrary role, invoke the worker, spend provider budget,
enable a schedule or queue release automation. The remaining autonomy boundary
is the authenticated owner/reviewer receipt transport followed by a disabled-by-
default scheduler that composes intake, worker and signed-result progression.

### Disabled autonomous cycle and immutable receipt transport — 2026-09-22

`VersionedS3ReceiptTransport` reads only the exact owner and reviewer object
versions under a plan-derived key in the existing versioned Factory bucket. The
envelopes bind the full intake plan, signer identity and signed payload; intake
still performs the cryptographic verification. Dynamic buckets, prefixes,
unversioned reads, SDK retries, oversized/duplicate JSON and changed bindings
are denied.

`AutonomousCycle` composes that transport with authenticated intake, one
`DispatchWorker` run and one `SignedResultProgressor` transition. It is disabled
unless explicitly constructed with `enabled=True`, performs at most one new role
invocation per step, and returns `NEEDS_RECONCILIATION` rather than repeating a
`STARTED` outcome. It cannot dispatch release automation and stops at
`RELEASE_READY`. No schedule, receipt-writing permissions or provider allowance
are deployed yet; those remain the final activation boundary.

### Bounded unattended scheduler — 2026-09-22

`AutonomousScheduler` adds the reusable scheduler-side tick without deploying a
schedule. Each tick is bound to one exact factory, task, source commit, contract
digest and time window. It rereads authoritative state, stops without loading job
material when the task is paused, stalled, terminal or `RELEASE_READY`, and may
compose at most one worker invocation. Any job-source binding change, multi-call
result or release assertion fails closed.

The scheduler and cycle each require separate explicit enablement. External
concurrency remains safe through the existing deterministic lease, conditional
dispatch claim and unknown-outcome reconciliation rules. This closes the local
unattended orchestration component; it does not approve a Factory operating
contract, provider spend, receipt-writing authority or an EventBridge/GitHub
schedule. Those live inputs still require exact owner-authorized deployment and
an independently reviewed acceptance run.

### Authenticated immutable receipt publication — 2026-09-23

`VersionedS3ReceiptPublisher` handles owner receipt publication from one
prepared intake plan under the plan-derived bucket key. Reviewer publication
is disabled pending authentication of an actual independent Inspector verdict;
a prefilled `ACCEPTED` review payload is insufficient. The write uses canonical
JSON, a bound SHA-256 checksum, AES-256 storage encryption and `If-None-Match: *`;
success requires a concrete S3 object version. A wrong signer, unversioned result,
changed plan, oversized envelope or retry-enabled client fails closed.

The publisher does not grant S3 or KMS permission, choose work, approve scope,
enable the scheduler or authorize provider spend. The two roles still require
separate least-privilege deployment policies, and an uncertain write outcome must
be reconciled against S3 rather than blindly repeated.

### Owner-approved bounded operating allowance — 2026-09-23

Tim approved the first autonomous acceptance allowance: OpenAI `gpt-5.6-sol`,
USD 5.00 total, USD 0.25 per call, three calls maximum and a 24-hour maximum
window, with no production-release authority. The exact terms and owner event are
retained in `factory/autonomy/operating-contract.yaml` and its evidence record.

This is financial and scope authorization, not a claim that execution is live.
The contract remains default-deny while target enablement and independent
pre-activation review remain pending. The refreshed quote also expires after
24 hours and must be renewed if activation comes later. Code rejects `ACTIVE`
while any gate remains open or any approved financial/model/release term drifts.

### Exact private acceptance target — 2026-09-23

The isolated private repository `timbrydges/tims-factory-autonomy-acceptance`
(repository ID `1382496429`) now contains the immutable
`deterministic-text-fingerprint` task contract at commit
`fcb4c535d4ea00962b26db14f59e34917ef2389f`. The contract SHA-256 is
`7ca5363f88bc43e31436e1c8640bb9516a705aa07dda82519a690a9301a9b9fa`.

The operating allowance and retained evidence bind the exact private repository,
task, commit, Git blob and content digest; any drift fails closed. This verifies
only the repository and task-definition gates. Provider calls, scheduling,
infrastructure changes and production release remain disabled.

The active `Factory acceptance main` ruleset (ID `23853140`) protects the
default branch with no bypass actors. It requires a pull request, an up-to-date
`test` status check, and blocks deletions and force-pushes. These controls are
also bound into the operating contract and evidence record.

### Official provider pricing reference — 2026-09-23

Official OpenAI documentation confirms that `gpt-5.6-sol` is available on the
Responses API with Standard short-context rates of USD 4.00 per million input
tokens and USD 20.00 per million output tokens. Long-context pricing begins
above 272,000 input tokens.

The operating contract binds a 42,020-byte conservative request ceiling and
4,096 output-token ceiling. Treating every request byte as one input token,
the maximum modeled Standard call cost is exactly USD 0.25000000. The live
adapter still recomputes the actual request bound before obtaining credentials.

The current owner review exception and remaining activation conditions are
collected in `docs/FACTORY_PREACTIVATION_REVIEW.md`.

This retained reference does not close the activation-time
`fresh_provider_pricing` gate. A quote no older than 86,400 seconds must still
be observed immediately before activation. No credential was created and no
provider call was made.

The official model and pricing pages were rechecked at
`2026-09-29T05:45:10Z`. The Standard short-context rates remain USD 4.00
input and USD 20.00 output per million tokens; the quote expires at
`2026-09-30T05:45:10Z`. GPT-5.6 implicitly caches by default and bills cache
writes at USD 5.00 per million input tokens. The acceptance adapter now sends
`prompt_cache_options.mode=explicit` without any breakpoints, so this bounded
request cannot create a cache write. The exact USD 0.25 maximum cost estimate
therefore uses the applicable uncached rate. The observation and source URLs
are in `factory/evidence/openai-gpt-5.6-sol-pricing-quote-2026-09-28.json`.
This closes the pricing gate only while the quote is fresh; runtime checks
reject calls after expiry. A later activation must renew the quote if the
remaining gates take longer. No credential was read or provider call made.

### Broker-only provider credential path prepared — 2026-09-23

The runtime now includes an AWS Secrets Manager credential source that reads
only the exact Factory OpenAI secret at `AWSCURRENT`, using a no-retry,
exact-region client, and exposes it only as a 300-second in-memory lease to the
provider adapter. Secret values are never represented in Terraform, evidence,
logs, or role payloads.

Terraform defines a dedicated rotating KMS key, recoverable secret metadata,
and a standalone least-privilege reader policy restricted to the exact secret,
exact version stage, and KMS decryption through Secrets Manager in
`ca-central-1`. The policy is attached only to the isolated broker role.

The live read-only verifier at `e5930fb647b6a5ac0abfb61fdb2691e0691ece6b`
confirmed broker version `:4` and latest remain disabled, exactly one
`AWSCURRENT` secret version exists, the customer-managed KMS key rotates, and
the two exact managed policies are attached to the broker role. It checked
their policy documents without retrieving the secret value or calling the
provider. Evidence and screenshot hash are recorded in
`factory/evidence/acceptance-credential-stage-live-verification-2026-09-28.json`.
Together with the disabled composition proof and implementation tests, this
closes the credential path deployment gate. It does not prove OpenAI accepts
the staged key; that requires a separately authorized bounded live call after
all activation gates pass. No provider call was made.

### Exact live-target authorization path prepared — 2026-09-23

The live qualification authorizer now binds the checked-in owner event to the
exact `coding_primary_sol_live` / `gpt-5.6-sol` pair. It independently requires
Tim's identity, the locked corpus digest, an exact source commit, a bounded spend
reservation, and matching enable switches in both the live policy and model
catalog. The unapproved challenger remains denied even if its switches drift on.

Merged PR #198 changes both Sol target switches to true while leaving
the unapproved challenger false. The authorizer also requires an `ACTIVE`
contract with no pending gates and fresh paired pricing; two switches alone
cannot authorize a call. The owner waived the separate pre-activation reviewer;
the exact merged profile hashes and switches are recorded in
`factory/evidence/sol-target-technical-enablement-2026-09-29.json` to close
the technical target gate. No credential was requested, no provider call was made, and
production release remains denied.

### Operational backend boundary prepared — 2026-09-23

The role-side operational backend now re-loads the retained operating allowance
at every activation, reservation and execution boundary. It accepts only the
exact `deterministic-text-fingerprint` task, `coding_primary_sol_live` target,
`gpt-5.6-sol` model, activation source and contract digest. Its injected task
executor receives no provider credential, and requests remain bounded to 42,020
bytes, USD 0.25 per call and three calls.

The backend defaults disabled and the checked-in allowance still has pending
gates, so both controls independently deny execution. This closes only the
backend-boundary implementation subgate; `operational_role_backend_deployment`
remains pending until this boundary is composed into a fresh immutable Builder
Lambda version and independently verified. No operational backend was deployed,
no provider call was made, and production release remains denied.

The acceptance budget implementation reserves each dispatch atomically in an
isolated DynamoDB table. Replays can reuse only an identical durable dispatch
record; three attempted calls at USD 0.25 each exhaust the allowance, and
unknown outcomes fail closed. The Terraform table and Builder policy are
prepared but the policy is unattached. This does not close the operational
deployment or provider activation gates.
Before invoking its injected task executor, the Builder backend also makes a
consistent read of the exact dispatch reservation and rejects missing or
changed records. The live acceptance broker and Lambda composition remain
separate pending work.
The Builder now forwards the exact activation, dispatch, source commit and
contract digest to a bounded acceptance-broker Lambda client. The client pins
the regional version, disables retries, sends no provider credential and
rejects altered response bindings, output digests or costs above USD 0.25.
At this preparation stage, the broker service was not composed into its
deployed disabled Lambda shell. The client alone cannot make a provider call
while the role kill switch is false. Later deployment evidence appears below.

An isolated acceptance-broker service core now validates the exact request,
activation window and fresh pricing, independently reads the budget reservation,
and makes a durable at-most-once claim before calling an injected credential-owning
provider adapter. A completed claim may return the same recorded result; a
started or unknown outcome cannot cause another provider invocation. Its
encrypted claim table and narrow, unattached IAM policy are prepared in Terraform.
The provider adapter composition, credential lease and IAM attachment remain
pending. The checked-in contract still denies operational execution.

The deployable role package also contains a Builder-only signed operational
boundary probe and a CloudFormation kill switch hard-coded false across all
three role functions. This permits model-free AWS verification of the declared
backend limits before any operational invocation is representable. The probe
was deployed in a prior model-free role transport verification. The Builder
version attests to the disabled boundary, but the operational backend is not
composed into the Lambda handler; this does not close
`operational_role_backend_deployment`.

The next role package includes the operating contract and its referenced
evidence. Its Builder probe loads that contract and instantiates the actual
`AcceptanceOperationalBackend` with inert dependencies and `enabled=False`
before signing the limits. This update is prepared for a fresh role version;
the operational dispatch handler, budget table and broker invocation grant are
still absent. It does not close the deployment gate or enable provider calls.

The subsequent Builder package composes the operational role execution service,
separate acceptance budget store, and pinned credential-free broker client.
The disabled Builder boundary probe now constructs that same service with inert
clients and checks the exact state table, budget table and broker version 3
binding before signing its model-free attestation. This construction performs
no AWS or provider IO and does not enable the operational handler.
Deployment-owned activation data must match the packaged commit, exact task and
contract digest, a numeric broker version, an unexpired 24-hour window, and the
fully gated operating allowance. The CloudFormation role flag is still false,
and the Builder IAM still grants only canary state access: operational events
are rejected before AWS I/O. This source preparation does not close
`operational_role_backend_deployment`; the disabled version must be deployed
and probed, then operational IAM and activation reviewed separately.

### Disabled acceptance broker cloud probe — 2026-09-26

The isolated `tims-factory-provider-broker:1` Lambda passed its pinned,
model-free probe in `ca-central-1`. The reviewed evidence is
`factory/evidence/acceptance-broker-canary-2026-09-26.json`. Its role permits
only its own log writes, and the handler accepts only the deployment probe.
The verified response reported zero provider calls, no credential read, no
release dispatch and a disabled broker. This verifies deployment of the
broker's disabled shell. It does not close the credential path, operational
backend or scheduler activation gates. The owner later waived the separate
pre-activation reviewer for this task; see the review packet.

The next broker shell composes the actual `AcceptanceBrokerService` and
`AcceptanceOpenAIProvider` with inert IO and both enable switches false during
its probe. It must be separately deployed and verified before its cloud
composition is claimed. Operational provider calls remain unreachable.

### Least-privilege receipt-writer IAM prepared — 2026-09-23

Terraform now defines separate, unattached owner and independent-review writer
policies. Each permits only `s3:PutObject` to its exact receipt suffix beneath
`factory-scope-receipts/*/` and requires AES256 server-side encryption. Neither
policy grants reads, listing, deletion, version deletion, ACL changes, Factory
state access, release access, or cross-writer publication.

This closes only the IAM implementation-preparation subgate. The
`least_privilege_receipt_writer_iam` activation gate remains pending until the
policies are deployed, attached to separately verified publisher identities,
and canaried. No policy was attached, no receipt was published, and production
release remains denied.

`scripts/inspect_receipt_writer_iam.py` performs a read-only preflight against
the existing owner and inspector signing roles. It requires their deployed
CloudFormation template and OIDC trust to match the reviewed source, and both
receipt policies to be exact and unattached. It does not attach policies,
publish receipts, or close the activation gate. A later guarded deployment
must still attach only the matching policy to each role and verify independent
publication and cross-role denial.

The live preflight at `58e4e277a809ff7e142a4bedb1d1bd438d03fdd0` passed:
the owner and inspector roles had exact, separate trust, the inspector execution
trust was enabled, and both exact receipt policies were unattached. The
operator screenshot hash is recorded in
`factory/evidence/receipt-writer-identity-preflight-2026-09-28.json`.
`scripts/prepare_receipt_writer_iam.py` now prepares an exact CloudFormation
change set adding only the owner policy to the owner role and reviewer policy
to the inspector role. It verifies the old template, policies and trusts before
execution, and checks resulting IAM permissions with read-only simulation.
Actual receipt publication requires a later isolated canary; this preparation
does not close the receipt-writer activation gate.

The guarded CloudFormation update at `41f15a74b6d1772487107762fec86009250808b5`
attached the two exact policies to separate roles. The verifier checked trust,
attachments and policy documents, then IAM simulation allowed each role's own
encrypted `PutObject` while denying cross-writer, unencrypted and read requests.
The live screenshot hash is in
`factory/evidence/receipt-writer-iam-live-verification-2026-09-28.json`.
No S3 object was written by that check.

The owner and inspector signing workflows now offer a manual
`receipt_iam_canary` input, default false. Each owner-dispatched run uses its
existing OIDC signing identity to write one versioned AES256 object under a
random digest with an invalid approval body, then requires cross-writer and
unencrypted writes to return `AccessDenied`. The ordinary signing canary
remains separately gated. Two successful live runs are required before the
receipt-writer IAM gate can close; neither canary signs an approval or enables
the schedule, broker or provider.

Both isolated canaries passed on the same reviewed `main` commit
`aee0cebfdd0af7224b2fd5828f97c162a6b00497`: owner run
`36527044416` and inspector run `36527291302`. Each assumed its distinct
OIDC role, wrote one inert AES256 versioned object to only its own suffix,
and received `AccessDenied` for cross-writer and unencrypted writes. The
ordinary signing jobs were skipped; neither run published an approval receipt
or called a model. The run IDs, object versions and body digests are recorded
in `factory/evidence/receipt-writer-iam-canary-2026-09-28.json`. This closes
`least_privilege_receipt_writer_iam` while the remaining activation gates and
disabled execution boundary remain in force.

### Acceptance infrastructure read-only verifier — 2026-09-27

`scripts/verify_acceptance_infrastructure.py OUTPUT_JSON` checks the two
protected DynamoDB tables, customer-managed rotating KMS key, empty provider
secret metadata, and five unattached IAM policies in the exact AWS account.
It reads no secret value and writes its account-scoped evidence only to the
operator-supplied local path. The verifier does not close any live activation
gate or grant the Builder, broker or scheduler operational permissions.

### Disabled scheduler deployment and canary prepared — 2026-09-23

Terraform now contains an explicit opt-in for creating the acceptance schedule,
with the opt-in false by default and the deployed schedule hard-coded
`DISABLED`. Its service role can invoke only the exact acceptance Lambda alias,
is source-account and exact `default` schedule-group bound, sends only the approved task
identity, retains events for at most 60 seconds, and performs zero retries.

A read-only canary verifies the schedule name, disabled state, cadence, target,
role, payload and retry limits without invoking or modifying it. This closes
only the implementation-preparation subgate; `disabled_schedule_deployment_and_canary`
remains pending until the operational backend exists, the disabled schedule is
deployed, and the canary passes in AWS. No schedule was deployed or enabled, no
provider call was made, and production release remains denied.

### Disabled acceptance controller target prepared — 2026-09-28

The acceptance schedule's exact target alias now has a separately staged
CloudFormation deployment. Its Lambda role can write only its own logs, and its
handler accepts only a model-free disabled-deployment probe. A guarded change
set creates the function, immutable version and `acceptance` alias, followed by
verification of the deployed code hash, alias, IAM boundary and disabled probe.
This prepares the scheduler target without enabling the operational backend or
the schedule. Neither is claimed deployed until the AWS verification passes.

The schedule deployment helper requires the verified disabled controller alias,
then accepts a Terraform plan only when it creates the exact scheduler role,
its single-alias invoke policy and the `DISABLED` schedule. It applies the saved
plan and checks the schedule and role policies afterward. It also permits an
in-place correction from the previously staged schedule-ARN trust to AWS's
required exact schedule-group trust while creating only the disabled schedule.
A read-only reconcile
path handles an interrupted apply without replaying it. Schedule deployment
still requires the AWS canary; this source change enables no schedule or model.

### Disabled schedule deployed and canaried — 2026-09-28

The guarded Terraform plan at `fdee64e8a349a1c902e68bc85d8d8079d1e51268`
updated only the execution role's trust to the exact `default` schedule group
and created the acceptance schedule in `DISABLED` state. The AWS canary and
post-apply IAM/state verifier passed; the reported model-call count was zero.
The operator's CloudShell screenshot is transcribed in
`factory/evidence/disabled-schedule-live-verification-2026-09-28.json` and its
SHA-256 is retained there. This closes `disabled_schedule_deployment_and_canary`.
At this deployment, operational backend and receipt-writer IAM remained
separate gates. The owner later waived the separate pre-activation reviewer;
this schedule still does not run unattended work.

### Disabled schedule input binding corrected — 2026-09-29

The guarded plan at `b371b3333b7d1bfb31b94af7aa86bedbdd29eb1b` changed
only the existing schedule's target input from `factory` to
`tims-software-factory`. Its AWS canary passed with the schedule still
`DISABLED` and zero model calls. The operator screenshot and SHA-256 are
recorded in
`factory/evidence/disabled-schedule-binding-verification-2026-09-29.json`.
This does not authorize schedule activation. The subsequent owner exception to
the independent pre-activation review is recorded separately.

### Disabled operational backend composition deployed — 2026-09-28

The guarded role transport update from `0bbb5bdbbbaa23546b0be67c1fd56e65177b045b`
published Builder version `:8`. Its signed, model-free boundary probe constructed
the actual role service with inert clients and checked the exact state, budget
and pinned broker v3 bindings. The CloudShell verifier returned to the prompt
with zero model calls, no provider credentials in the Builder role and the
operational execution flag false. The operator screenshot and its SHA-256 are
recorded in `factory/evidence/operational-backend-live-verification-2026-09-28.json`.
This closes `operational_role_backend_deployment`. The credential path was
subsequently verified separately; fresh pricing, target enablement, receipt
writers remained pending at this deployment. The owner later waived the separate
pre-activation reviewer. The schedule and operational
roles remain disabled.

The guarded broker code update at `39c7a3b19a2f50d3d9bef19b04e69024d51032e4`
published immutable broker version `:4` while retaining the exact two staged
policies and disabled environment. Its model-free probe composed the real broker
service with inert IO, then returned `DISABLED_BROKER_COMPOSITION_VERIFIED`:
zero provider calls, no credential read and no release dispatch. The operator
screenshot and its SHA-256 are recorded in
`factory/evidence/acceptance-broker-composition-live-verification-2026-09-28.json`.
This closes the disabled composition deployment subgate. It does not exercise
the credential lease; the separate read-only credential-stage verification
above confirms its deployed binding while keeping the broker disabled.

### UI design standard

Every drafted Bonus Library task that changes a page or component
(`src/app/**/*.tsx` or `src/components/**/*.tsx`, not API routes) carries the
rules in `src/factory_runtime/ui_standard.py` (`bonus-library-ui-v1`): the
`globals.css` tokens and shared classes, labelled full-width form fields, one
primary button, sectioned layout, no inline styles, responsive at 720px and
360px, copy buttons for URLs, and plain copy. The Builder receives them as
contract requirements; the independent reviewer reviews against the same
contract and must reject UI that misses one; the generated acceptance test
checks that each changed UI file uses `className=` and has no `style={{`.
Changing a rule changes the version and every later contract digest.

Generated tasks also run every existing `tests/*.test.mjs` in the sandbox
(what the repository's CI runs), so a change that breaks another test is
repaired or stopped before it can reach a pull request. (Found when the first
UI redesign passed its own tests but broke four existing ones in CI.)
