export const meta = {
  name: 'iga-p2-wave-c-resume2',
  description: 'RESUME IGA Phase 2 M1 Wave C (after an org spend-limit stop): backend scenarios B1-B24 with mutation proofs, composite-FK suite, 10k load test, backend halves of E1-E16 in worktrees with adversarial review and fix',
  phases: [
    { title: 'Implement', detail: 'one agent per work item, own worktree, own database' },
    { title: 'Review', detail: 'adversarial review of test strength and spec conformance' },
    { title: 'Fix', detail: 'fix confirmed findings in the same worktree' },
  ],
}

const REPO = 'C:/Users/Ritam Kumarb Kundu/Desktop/Broadcom/authsec/authsec'
const WT = 'C:/Users/Ritam Kumarb Kundu/Desktop/Broadcom/authsec/m1-wt'
const GAP = 'C:/Users/Ritam Kumarb Kundu/AppData/Local/Temp/claude/c--Users-Ritam-Kumarb-Kundu-Desktop-Broadcom-authsec-authsec/c2e9868c-f8e8-444c-9916-18d7cb9be499/scratchpad/gap.md'
const BASE = args.base

const COMMON = (key) => `You are implementing part of IGA Phase 2 milestone M1 in the Go backend (module github.com/authsec-ai/authsec).

RESUMING. A previous agent worked on this item and was stopped by the organisation's spend limit. Its work is COMMITTED on your branch as 'WIP m1/${key}: Wave C work in progress ...' (new test files only; not reviewed, possibly unfinished or not compiling). Start with git log --oneline ${BASE}..HEAD and git diff --stat ${BASE}..HEAD, read those files, and compare them with the requirements below: finish what is missing, fix what is broken, keep what is right, delete throwaway probes (files named *dump* or *probe* or *investigate* that exist only to print state) once their purpose is served. Add new commits; never rewrite history.

WHERE YOU WORK. Your own git worktree is ${WT}/${key} on branch m1/${key}, created from branch 'graph' at commit ${BASE} (which already contains all of M1's implementation from Waves A and B (collection, trust, S2, classification, lists, every detail route, traversal, evidence, Changes)). cd into it first (every Bash command: cd "${WT}/${key}" && ...), check 'git branch --show-current' says m1/${key}, and read/edit files ONLY under that directory (use absolute paths under it for Read/Edit/Write). Never edit files under ${REPO} (the main checkout) and never touch the 'authsec-prod-mcp' worktree. Commit your work on your branch (git add + git commit; message ends with the line 'Co-Authored-By: Claude Opus 5.5 (1M context) <noreply@anthropic.com>'). Never push, never merge, never rebase, no deploys, no production access of any kind.

AUTHORITY. The spec is .claude/specs/SPEC-iga-phase2-graph.md (≈6600 lines; grep headings with: grep -n '^#' on it). §5 API contracts are FROZEN: match field names and shapes exactly. Where the spec is silent or contradicts itself, follow .claude/specs/P2-DECISIONS.md (recorded decisions D-1..D-93, revised after an adversarial audit) — read it fully. WHERE THIS PROMPT AND P2-DECISIONS.md DISAGREE, P2-DECISIONS.md WINS (e.g. D-13 sorts, D-17 counts, D-18 memberships, D-22 group boundaries, D-24 facts, D-35 limitations on graph elements, D-68 Changes scope, D-77 tab envelopes and section paging, D-78 workload-resources holders and holder-level restrictions, D-79/D-80 evidence, D-84 1-based statement index, D-85 provider_attrs allowlist). If you hit a NEW ambiguity not covered there, choose the most conservative behaviour (never claim more than the data proves; never END what could not be read; never guess an account; never merge two claims), implement it, and report it under spec_questions. Do not silently build around a spec error. What M0 built is in .claude/specs/P2-EVIDENCE.md. A detailed gap analysis of your task (file:line of what exists, exact missing requirements with spec line numbers, data sources, spec issues) is in ${GAP} — read the section(s) named below; it predates Wave A, so re-check what now exists.

SHARED FOUNDATION (build on it; do not rewrite it): internal/igaread/{snapshot.go, errors.go, refs.go, cursor.go, envelope.go, common.go} and whatever Wave A added (internal/igaread/nodes.go shared node helpers — node state per D-1, resource kind per D-16, row scanners; lists.go; lookup.go; classification.go with LatestClassification / CanClassify / ClassificationSeq; pipeline.go; coverage.go). REUSE these helpers instead of writing parallel ones; if one you need is missing, add it to a NEW file named after your item with exported, documented names. controllers/platform/iga_graph_read_controller.go has serve(c, fn); your routes are already registered in controllers/platform/iga_graph_read_routes.go and answer 501 from the stub file(s) you own — replace those stub files whole. Tests: tests/integration/p2_read_harness_test.go (l.api() → get/do/asWorkspace/withClaims/requiredPermission; dig/digs/digl/num/errCode/refOf/refUUID/qs/mustStatus) over the P2-0 lab tests/integration/p2_0_lab_test.go (the REAL scan worker and projector with AWS fakes). Build end-to-end fixtures through the lab (scanAndProject) wherever the fakes allow; insert rows directly only for states the fakes cannot produce, and say so in the test.

DATABASES. PostgreSQL runs in docker container 'p2pg' on localhost:55433 (user authsec, password pw). YOUR databases are iga_w_${key} (at 036) and igt_w_${key} (empty; tests/igagraph rebuilds its schema). Always run tests with: export IGA_TEST_DSN='postgres://authsec:pw@localhost:55433/iga_w_${key}?sslmode=disable' TEST_DATABASE_URL='postgres://authsec:pw@localhost:55433/igt_w_${key}?sslmode=disable' GOFLAGS=-p=2. NEVER use any other database. To reset yours: docker exec p2pg psql -U authsec -d postgres -c 'DROP DATABASE IF EXISTS iga_w_${key} WITH (FORCE)' -c 'CREATE DATABASE iga_w_${key} TEMPLATE iga_tpl'. Do not modify migrations/master (the §3 DDL is verbatim from the spec); if DDL must change (for example a missing index for a §5.6 target), report it as a spec question with the exact DDL you would propose.

QUALITY BAR. Match the surrounding code: comment density (explain WHY, cite spec sections), naming, idioms. All reads run inside Reader.Read (one snapshot, one deadline); optional counts in Query.Optional; every query filters workspace_id AND provider='aws' where the table has provider; one query per edge kind or per tab section, never N+1 per row (§5.6). Every behaviour you add gets a test against real PostgreSQL. For every safeguard, do a mutation check: temporarily remove or invert it, run the test that should catch it, confirm it FAILS, restore the file byte-for-byte, and report the result; a test that still passes with its safeguard removed must be strengthened. Name new test files p2_${key}_*_test.go and prefix every new private test helper with '${key}' (other agents write tests in the same package at the same time). MUTATION SAFETY: before editing a file for a mutation check, copy the original to the session scratchpad directory, restore from that copy afterwards and verify with sha256sum -- an agent in an earlier wave died mid-mutation and left a safeguard inverted, so an in-memory backup is not enough. The full integration package now takes ~9 minutes: run it with -timeout 60m, and run targeted -run patterns while iterating. Keep changes to files outside your ownership minimal and additive, and list them.

BEFORE YOU COMMIT, all of these must pass in your worktree and you report their output tails: gofmt -w on every Go file you created or modified (gofmt -l on this Windows checkout also flags CRLF line endings, which git normalizes); go build ./...; go vet on the packages you touched; bash scripts/ci-iga-isolation-check.sh; your new tests; and the existing Phase 2 suites: go test -count=1 -p 1 -run 'TestP2' ./tests/integration/ ; go test -count=1 -p 1 ./tests/igagraph/... ./internal/igagraph/... ./internal/igaread/... .

YOUR FINAL ANSWER is the structured report; worktree_path is ${WT}/${key}; branch and head_commit must be real.`

const ITEMS = [
  { key: 'bdb', stubs: '(none: tests, plus fixes the tests expose)',
    title: 'Backend scenarios through the real pipeline: B1, B4, B8, B10, B11, B13, B18, B21, B24, E1 assertions',
    gap: 'the "Bscen" section (B1, B4, B8, B10, B11, B13, B18, B21, B24, E1 entries)',
    body: `Write the §7.3 backend scenarios that are missing or partial, each through the P2-0 lab (the REAL worker and projector) unless the gap notes say a direct fixture is required, each with its mutation proof (§7.3: "each counts only once removing its safeguard makes it fail"). First check which of them Waves A and B already added (grep tests/integration for B1..B24 and the scenario names) and only add what is missing or strengthen what is weak. Follow the Bscen gap entries precisely: B1 two workloads share one role (two executes_as, one identity; mutation: drop the source from RelationshipKey); B4 IAM denied on rescan -> zero rows ended, last_confirmed_at unchanged on stale rows, AND the non-vacuity control where the same fixture with reached surfaces does end them (mutation: canEnd trusting the wrong signal); B8 support ends then reappears with the same immutable key -> restored with the same id and first_seen_at, support current, edges ended during the gap NOT revived, plus policy/statement reappearance and the recognition_only workload rule (mutation: treat reappearance as recreation); B10 DB half: a boundary gives an assignment of kind boundary and ZERO grants, a Deny statement ZERO grants (mutation: remove the boundary skip); B11 reorder keeps ids, Sid edit keeps id with one new revision, Sid-less edit replaces (mutation: index-keyed statements); B13 hardening with an existing idle barrier row; B18 scope() rejects an unknown target and every Partitions() target resolves, and every models.NodeClasses entry resolves in SupportColumn and NodeTable (mutation: a default table in scope()); B21 inline half with its own mutation (inline incarnation from holder.NativeID) and the retired_reason / ended assertions; B24 write side: retire -> restore -> two further projections that overwrite the node row -> both events remain with rev = the publication of their run, run and reason (mutation: skip EventLog.Restored); E1: first publication is rev 1 and zero iga_agents / iga_agent_instances rows after an AWS scan. ALSO fix and prove these defects no task owned (the critic section of the gap file; P2-DECISIONS D-61, D-64, D-67): (a) D-64 projectCredentials writes lifecycle='revoked' for an Inactive key and UpsertCredential's conflict target is the partial index excluding revoked rows, so every projection INSERTS another revoked row and the original stays active — update in place, test that N rescans of an inactive key leave exactly one row (mutation-check); (b) D-61 load.go ConnectedAccounts must use status <> 'revoked'; (c) T4.4 member_of and task_execution_role have no tests — add lab helpers for ECS task definitions (task role + execution role) and IAM users in groups, and test both edges end to end; (d) the T4.9 zero-unevidenced-edges assertion covers only the one-Lambda slice — extend it to member_of, task_execution_role, can_assume and two accounts; (e) workspace deletion: iga_publication_run_fkey, iga_sr_run_fkey and iga_le_run_fkey are ON DELETE RESTRICT to cloud_scan_run, so deleting a workspace (or GC of runs) after a projection is likely to fail — test it; if it fails, do NOT change migrations: report the exact failure and the DDL you would propose as a spec question; (f) the §4.10 unit tests (every Partitions() target resolves in scope(); every NodeClasses entry resolves in SupportColumn and NodeTable). If a scenario exposes a real defect, fix the production code (minimal, commented) and say so. Test files p2_bdb_*_test.go.` },
  { key: 'bfk', stubs: '(none: tests)',
    title: 'B9 and B20: every composite foreign key rejects a foreign-workspace (and, for collection facts, a foreign-integration) row',
    gap: 'the "Bscen" section (B9 and B20 entries)',
    body: `Implement B9 and B20 exactly as the Bscen gap entries list them: one subtest per composite FK of migrations 027-036 (the list is in the gap notes; re-derive it from pg_constraint so none is missed), each inserting a child row in workspace A that references a row that exists only in workspace B (and, for cloud_group_membership, cloud_policy.holder_identity_id, cloud_policy_attachment principal and policy, cloud_observation.policy_id: a row of the SAME workspace but ANOTHER integration) and requiring SQLSTATE 23503 with the EXPECTED constraint name; each paired with a same-workspace, same-integration control that is accepted. The deferred iga_le_publication_fkey is checked at COMMIT (or SET CONSTRAINTS ALL IMMEDIATE). Add a catalog-driven guard: query pg_constraint (contype='f') over the iga_* and the Phase 2 cloud_* tables and assert every FK has a subtest and that no single-column FK references a workspace-scoped table (§2.9). Mutation proof: in the test database (never in migrations), replace one composite FK with a single-column FK; the foreign insert is then accepted and the test must fail; restore. Home: tests/igagraph (it rebuilds the schema per run from migrations/master) with TEST_DATABASE_URL on igt_w_bfk.` },
  { key: 'load', stubs: '(none: tests/load)',
    title: 'T6.10: 10 000-workload fixture and the §5.6 performance targets',
    gap: 'the "S5S6class" section, T6.10 entry',
    body: `Implement T6.10 (§5.6): a generated fixture of 10 000 workloads per workspace with realistic ratios (state them: e.g. ~3 000 roles, 500 users, 50 groups, 2 000 policies with ~6 statements each, grants per assignment, ~20 000 resource references, can_assume edges incl. cycles, several runs of history with revisions and lifecycle events), seeded DIRECTLY with bulk SQL into iga_* / cloud_* rows that satisfy every constraint (projection throughput is not a §5.6 target; say so), in tests/load (new package; skipped unless IGA_LOAD_DSN is set; point it at iga_w_load). Measure p95 over at least 50 iterations per read, warm cache, sequential, on this machine, for every §5.6 row: lists (first page, a deep cursor page, q search, account filter, facets on) against 400 ms; totals and facets within the 3 s budget; each detail tab against 300 ms; /graph with display defaults against 1.5 s; /evidence against 300 ms; Changes against 500 ms, through the real HTTP handlers (RegisterIGAGraphReadRoutes over a gin engine). Record results (hardware, methodology, p50/p95/max per read) in tests/load/RESULTS.md. A target missed is a defect: find the cause (EXPLAIN ANALYZE), fix the query in internal/igaread if possible, and re-measure; if only an index would fix it, do NOT change migrations; write the exact proposed DDL and the measured before/after (you may create the index in iga_w_load to measure) as a spec question.` },
  { key: 'egates', stubs: '(none: tests, plus fixes the tests expose)',
    title: 'Backend halves of the §7.1 E1-E16 gates through HTTP',
    gap: 'the "Bscen" section (E1-E16 entries)',
    body: `For each §7.1 scenario E1-E16 (read §7.1 fully), write the BACKEND half as an integration test through the lab and the real HTTP routes (l.api()): what the API must return at each step of the scenario, asserted field by field against §5.3. E15 is UI-only (skip, say so). E14: every route in RegisterIGAGraphReadRoutes called with ids from another workspace -> 404 not_found (table-driven over the route list, so a new route is covered automatically), and list routes never return another workspace's rows. E16: the existing GitHub /api/iga/v1/identity-accounts, /agents and discovery routes are unchanged and show no AWS rows. E12: a publication between pages -> 409 revision_stale; a classification between pages of a classification-sorted list -> 409 listing_changed. E9: a denied surface appears in /coverage and meta.coverage and the affected rows are stale with limitations. E11: cross-account trust, a cycle, the budgets. Where a scenario needs the real AWS lab (S8) or the console, assert what the backend can and list the rest. If a test exposes a defect in production code, fix it (minimal, commented) and report it. Test files p2_egates_*_test.go.` },
  { key: 'contract', stubs: '(none: tests, plus fixes to contract drift in controllers/platform/iga_graph_read_*.go and internal/igaread)',
    title: 'Frozen-contract conformance: every §5.3 route, field by field',
    gap: 'the "S6core", "S6detail" and "S6graph" sections (for the field lists)',
    body: `§5 is FROZEN: the console (Aditya's team) builds against these exact shapes. Build ONE rich lab fixture through the real pipeline (two connected accounts plus one unconnected; a Lambda and an ECS task definition sharing a role; a Bedrock agent; a user in a group with a boundary; two policies granting the same action on one selector, one Sid-less; a NotResource statement; a Deny statement; cross-account and OIDC trust with a cycle; one unreadable document; one denied surface), then call EVERY route in RegisterIGAGraphReadRoutes and the three Phase 2 discovery routes, and compare each response field by field with the §5.2 envelopes and every §5.3 example and prose list (field names, nesting, types, typed refs "<type>:<uuid>", null vs absent, RFC 3339 UTC times, meta.rev / published_at / graph_state, list meta.next_cursor / limit / total_known / total / facets / coverage, detail meta.capabilities, the §5.2 error envelope and status for 400 / 404 / 409 / 503). Write the result as a table-driven contract test (p2_contract_*_test.go) that pins every field the spec names, so any future drift fails a test. Where the implementation deviates from §5 and P2-DECISIONS does not sanction it, fix the implementation (minimal, commented) -- never the test. Where §5 is ambiguous and P2-DECISIONS says nothing, choose per the conservative rule and append a D-9x entry to P2-DECISIONS.md. Report every deviation found, fixed or sanctioned.` },

]

const REPORT = {
  type: 'object',
  properties: {
    key: { type: 'string' },
    worktree_path: { type: 'string' },
    branch: { type: 'string' },
    head_commit: { type: 'string' },
    files_changed: { type: 'array', items: { type: 'string' } },
    summary: { type: 'string' },
    tests: { type: 'array', items: { type: 'object', properties: { name: { type: 'string' }, proves: { type: 'string' }, result: { type: 'string' } }, required: ['name', 'proves', 'result'] } },
    mutations: { type: 'array', items: { type: 'object', properties: { safeguard: { type: 'string' }, test: { type: 'string' }, caught: { type: 'boolean' } }, required: ['safeguard', 'test', 'caught'] } },
    gate_output: { type: 'string' },
    outside_ownership_changes: { type: 'array', items: { type: 'string' } },
    deviations: { type: 'array', items: { type: 'string' } },
    spec_questions: { type: 'array', items: { type: 'string' } },
    not_done: { type: 'array', items: { type: 'string' } },
  },
  required: ['key', 'worktree_path', 'branch', 'head_commit', 'files_changed', 'summary', 'tests', 'mutations', 'gate_output', 'outside_ownership_changes', 'deviations', 'spec_questions', 'not_done'],
}

const FINDINGS = {
  type: 'object',
  properties: {
    findings: { type: 'array', items: { type: 'object', properties: {
      severity: { type: 'string', enum: ['blocker', 'major', 'minor'] },
      file: { type: 'string' },
      line: { type: 'integer' },
      problem: { type: 'string' },
      spec_ref: { type: 'string' },
      evidence: { type: 'string' },
      fix: { type: 'string' },
    }, required: ['severity', 'file', 'problem', 'spec_ref', 'evidence', 'fix'] } },
    verdict: { type: 'string' },
  },
  required: ['findings', 'verdict'],
}

const FIXED = {
  type: 'object',
  properties: {
    head_commit: { type: 'string' },
    fixed: { type: 'array', items: { type: 'string' } },
    rejected: { type: 'array', items: { type: 'object', properties: { finding: { type: 'string' }, why: { type: 'string' } }, required: ['finding', 'why'] } },
    gate_output: { type: 'string' },
  },
  required: ['head_commit', 'fixed', 'rejected', 'gate_output'],
}

const RUN = args.only ? ITEMS.filter(i => args.only.includes(i.key)) : ITEMS
const results = await pipeline(
  RUN,
  (it) => (args.prior && args.prior[it.key]) ? Promise.resolve(args.prior[it.key].rep) : agent(`${COMMON(it.key)}\n\nYOUR WORK ITEM (${it.key}): ${it.title}. Files: ${it.stubs}.\nGap analysis to read: ${it.gap} of ${GAP}.\n\n${it.body}`,
    { label: `impl:${it.key}`, phase: 'Implement', schema: REPORT }),
  (rep, it) => {
    if (!rep || !rep.worktree_path) return { rep, review: null }
    if (args.prior && args.prior[it.key] && args.prior[it.key].review) return { rep, review: args.prior[it.key].review }
    return agent(`You are an adversarial reviewer. (If the worktree has commits after the implementer's head_commit, they are the implementer's own later work: review the branch HEAD.) Another agent implemented IGA Phase 2 work item '${it.key}' (${it.title}) in the git worktree ${rep.worktree_path} (branch ${rep.branch}, commit ${rep.head_commit}), branched from 'graph' at ${BASE}. READ-ONLY: do not edit any file anywhere; you may run builds and tests, cd'ing into that worktree, using ONLY its databases: export IGA_TEST_DSN='postgres://authsec:pw@localhost:55433/iga_w_${it.key}?sslmode=disable' TEST_DATABASE_URL='postgres://authsec:pw@localhost:55433/igt_w_${it.key}?sslmode=disable' GOFLAGS=-p=2.\nAuthority: .claude/specs/SPEC-iga-phase2-graph.md (§5 contracts frozen; field names and shapes must match exactly) and .claude/specs/P2-DECISIONS.md. Gap analysis for context: ${it.gap} of ${GAP}.\nThe implementer's report: ${JSON.stringify(rep)}\nFind REAL defects, not style nits: (1) every requirement of the item that is missing, wrong, or shaped differently from the spec (quote spec lines); (2) behaviour that claims more than the data proves, merges two claims, ends what could not be read, guesses an account, leaks another workspace's rows, reads outside the §5.1 snapshot, or issues N+1 queries; (3) tests that would still pass if the safeguard were removed — pick the 3 most important safeguards, mutate each in place after copying the file to a temp path, run the test, copy the file back byte-for-byte and verify with git diff that the worktree is unchanged; report which were not caught; (4) regressions: run go build ./..., go vet, the isolation check, go test -count=1 -p 1 -run 'TestP2' ./tests/integration/ and ./tests/igagraph/... ./internal/... in the worktree. Verify each finding against the code before reporting it; drop anything you cannot substantiate. End with git -C ${rep.worktree_path} status --short to prove you left no changes.`,
      { label: `review:${it.key}`, phase: 'Review', schema: FINDINGS }).then(review => ({ rep, review }))
  },
  (x, it) => {
    if (!x || !x.rep || !x.review) return x
    if ((x.review.findings || []).length === 0) return { ...x, fix: null }
    return agent(`${COMMON(it.key)}\n\nYou are the FIXER for work item '${it.key}' (${it.title}). The implementation is committed in the worktree ${x.rep.worktree_path} on branch ${x.rep.branch} — do all your work there. An adversarial reviewer produced these findings:\n${JSON.stringify(x.review)}\nFor each finding: verify it against the code and the spec. If real, fix it and add or strengthen the test that proves it (with a mutation check). A previous fixer may have started: commits after the reviewed head are its work in progress (the last may be a 'WIP' snapshot) -- check them, keep what is right, finish the rest. If not real, reject it with a precise reason citing code or spec. Then run the full gate and commit on the same branch. Report head_commit, what you fixed, what you rejected and why, and the gate output tails.`,
      { label: `fix:${it.key}`, phase: 'Fix', schema: FIXED }).then(fix => ({ ...x, fix }))
  },
)

return results.map((r, i) => r ? { key: RUN[i].key, report: r.rep, review: r.review, fix: r.fix } : { key: RUN[i].key, failed: true })
