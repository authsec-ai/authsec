# Execution attribution (design, decisions Q1 and P1 of 2026-12-21 round 2)

Status: **proposal**. Nothing here is built except what section 3 calls "today". AS-344, AS-345.
AWS behaviour named below is from AWS documentation and is UNVERIFIED against a live account
unless marked otherwise.

## 0. The question

S04 ("High: a denied read of verified sensitive data by a linked model run with an explicit scope
violation") needs one **trusted execution id**: an id that names exactly one agent execution,
that AuthSec issued or verified itself, and that ties together

    execution -> model activity -> brokered AWS session -> AWS operation

Decision Q1: a decision id alone is not enough; session names and timestamps alone are not
enough; a dedicated, verified R3 session bound to exactly one execution can qualify. Until then
S03 stays Medium. Today the run link tops out at `supporting` with `execution_not_established`
(`services/agent_tracking_link.go`).

Terms (kept apart, as in the link code): `agent_id` (logical agent), `execution_id` (one run of
it, today nothing), `decision_id` (one R3 authorisation), `broker_session_id` (one STS session),
`event_id` (one AWS operation), `model_call` (one gateway decision log row).

## 1. What AWS telemetry alone can establish

From a CloudTrail record of a call made with an assumed-role session:

| Field | What it proves | Who sets it | Limit |
|---|---|---|---|
| `userIdentity.sessionContext.sessionIssuer.arn` | which role | AWS | shared roles: many agents and people |
| session name (last part of `userIdentity.arn`) | the name given at AssumeRole | **whoever called AssumeRole** | anyone the trust policy admits can pick any name, a lookalike included; lost on role chaining |
| `sessionContext.attributes.creationDate` | when the session began | AWS | time only; never a run |
| `sessionContext.sourceIdentity` | the identity set at AssumeRole | the first assumer; the holder cannot change it; survives role chaining | 64 chars; set by whoever assumed first, so only as good as the trust policy |
| `userIdentity.accessKeyId` (ASIA...) | the exact credential | AWS | must be joined to the AssumeRole that issued it |
| AssumeRole record: `requestParameters` (roleSessionName, sourceIdentity, tags, durationSeconds) and `responseElements.credentials.accessKeyId` | which session was issued with which tags and key | caller / AWS | the AssumeRole record arrives separately and may be in another region's trail (STS endpoint) |
| `errorCode` / `errorMessage` (AccessDenied ... "no session policy allows") | a denial, and when the message says so, that the SESSION POLICY denied it | AWS | message wording is not a contract; absent on some services |

Session tags are visible in the AssumeRole record and usable as `aws:PrincipalTag` in policies,
but are not copied into the records of later calls.

What AWS alone can never establish:

- an **execution**: AWS has no notion of an agent run; a session can be used by several runs, and
  one run can use several sessions;
- **who held** the credentials: they are bearer tokens for their whole life (15 min to 1 h);
- **model activity** outside Bedrock (OpenAI, Anthropic direct): never in CloudTrail; Bedrock
  `InvokeModel` is a management/data event without prompt content;
- **intent or task scope**: what the human asked the agent to do.

Trust limits: on a role others may assume, session name, SourceIdentity and tags are all
caller-chosen, so a lookalike is possible (the link reads `lookalike_session`). Timing alone is
`weak` (same role nearby, `link-windows/1`). CloudTrail delivery lags minutes and data events
(S3 object reads, Lambda invokes) appear only when the trail selects them.

## 2. What the R3 broker establishes today

`services/iga_gov_r3_runtime.go` `BrokerSession`, for an allow of a tool with an AWS scope:

- one STS session per **R3 decision** (`UNIQUE (workspace_id, decision_id)`, decision spent before
  STS is called, write-ahead row `iga_gov_runtime_broker_session`);
- `RoleSessionName = authsec-rt-<16 hex of the decision id>`;
- `SourceIdentity = authsec-<24 hex human>-a<12 hex agent>` (`awsbroker.BrokerSourceIdentity`);
- session tags `authsec-agent`, `authsec-human`, `authsec-decision`, `authsec-workspace`;
- the session policy = the tool's declared AWS scope (`igagov.SessionPolicy`), its hash kept;
- the decide caller is a delegated agent JWT-SVID (workspace from the trust bundle, human from the
  delegation token), so agent and human are verified by AuthSec.

Broker trust (decision Q8, migration 500) and its enforcement (Q2/Q3, migration 515, this
change): on a **dedicated** binding whose trust is verified exclusive (only AuthSec's principal,
with this connector's ExternalId, may assume it and set SourceIdentity and tags), nobody else can
mint a session on the role, so session name, SourceIdentity and tags on that role are AuthSec's.
On confirmed drift new sessions are suspended (`broker_role_trust_suspended`); sessions issued
before stay listed and run out.

So today, for a call on a dedicated exclusive binding, AuthSec can verify: workspace, human,
agent, R3 decision, tool, declared AWS scope, broker session -> AWS call. What it cannot verify:
the **execution**. The decide request's `session_id` and the gateway's `X-AuthSec-Run-Id` are
agent-asserted; the credentials leave AuthSec and may be used by whoever holds them.

## 3. Minimum changes for a trusted execution id (proposal)

Ordered; each step is useful alone. None changes a live alert, severity or containment; S04
stays unmapped until step 5 is in and approved.

1. **AuthSec issues the execution.** New runtime route `POST /authsec/runtime/executions`
   (delegated agent JWT-SVID, as decide): AuthSec creates `iga_gov_runtime_execution`
   (workspace, agent_ref, human, started_at, expires_at <= the delegation's, state, RLS) and
   returns `execution_id` and a short-lived **execution token** (signed by AuthSec, bound to
   workspace + agent + human + execution, never accepted from another agent identity).
   Ending: explicit `POST .../executions/:id/end` or expiry.
2. **Decide carries it.** `POST /authsec/runtime/decide` takes the execution token; the decision
   row stores `execution_id` only after verifying the token (never a body value). One decision
   belongs to exactly one execution.
3. **The broker stamps it, on dedicated bindings only.** For a decision with an execution and a
   dedicated, exclusive, not suspended binding: tag `authsec-execution=<id>` and a session name
   that carries both ids (e.g. `authsec-rx-<12 hex execution>-<16 hex decision>`, 64 chars max;
   the link parser accepts both forms). SourceIdentity is NOT changed: it stays
   human + agent so `source_identity` containment patterns keep matching. Record on the session
   row the issued `access_key_id` (STS returns it; it is not a secret) and `assumed_role_id`, so
   every call joins by `userIdentity.accessKeyId` exactly, not by name and time. Shortest
   duration (900 s) for executions.
4. **Model calls carry it.** The gateway sends the execution token instead of (or beside) the
   free `X-AuthSec-Run-Id`; the PDP verifies it and writes `execution_id` on the decision log
   only when verified (`run_id` stays as an agent-asserted label). Model call ->
   execution is then AuthSec-verified.
5. **Link grading.** `trackingExecutionOf` returns the execution id when: the session row has a
   verified execution, the binding is dedicated, trust exclusive over the session's creation, not
   suspended at creation, and the call's access key (or issuer + name + creation +
   SourceIdentity) matches. Then `link_strength = strong` becomes reachable and S04 can be mapped
   (with the scope violation of section 4).

Residual after step 5 (must be stated in every S04 explanation): the credentials are bearer
tokens for their life; an agent could hand them to another process. Verified means "issued by
AuthSec for this execution", not "used only by it". Closing that needs section 5.

## 4. Scope declarations

The declared scope already exists per tool: the R3 runtime intent's `aws` block (role, actions,
resources), compiled into the session policy. An **explicit scope violation** for S04 is then
observable from AWS alone: a call by the session that the session policy does not allow is denied
with a message naming the session policy. Proposal: classify it from the error code and message
(`session_policy_denied`, wording unverified) and compare the call's action and resource with the
stored intent of the decision's version. A per-execution task scope ("book a flight") is not
expressible today and needs the SDK (section 5).

## 5. What needs SDK or runtime instrumentation

- **Execution start/end in the agent**: an AuthSec SDK (or the gateway) calls step 1 at the
  start of a run and propagates the token to every tool call and sub-agent hop.
- **Credentials never leaving AuthSec's side**: the gateway (customer side) or an AuthSec SDK
  signs the AWS call itself, so the agent never holds the session credentials; only then is
  "used only by this execution" true.
- **Model calls outside the gateway**: invisible without the gateway or SDK hooks.
- **Task scope / intent declaration** per execution (what the human asked), for scope violation
  beyond the tool's static AWS scope.
- **Non-brokered AWS access** (agent's own role, instance profile, Lambda role): no execution
  binding is possible without runtime instrumentation; those calls stay at most `weak`/`supporting`.

## 6. Open questions

1. Execution lifetime vs delegation lifetime: may one execution outlive its delegation token?
   (Proposal: no.)
2. Sub-agents: does a child agent get its own execution (linked to the parent) or share it?
3. Is a `session_policy_denied` classification from error message text acceptable evidence for
   "explicit scope violation", or must it come from the stored intent alone?
4. Should step 3 refuse brokering to executions on shared/legacy bindings, or only leave them
   unlinkable above `supporting`? (Proposal: the latter; Q2 changes only dedicated bindings.)
