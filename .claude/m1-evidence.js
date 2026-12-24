export const meta = {
  name: 'm1-evidence',
  description: 'Draft, adversarially verify and assemble the IGA Phase 2 M1 evidence report',
  phases: [
    { title: 'Draft', detail: 'four section writers in parallel' },
    { title: 'Verify', detail: 'one adversarial verifier per section, correcting in place' },
    { title: 'Assemble', detail: 'one agent assembles the M1 report' },
  ],
}

const ROOT = 'C:/Users/Ritam Kumarb Kundu/Desktop/Broadcom/authsec'
const REPO = ROOT + '/authsec'
const SH = ROOT + '/m1-wt/_shared'
const EV = SH + '/evidence'
const SP = 'C:/Users/RITAMK~1/AppData/Local/Temp/claude/c--Users-Ritam-Kumarb-Kundu-Desktop-Broadcom-authsec-authsec/c2e9868c-f8e8-444c-9916-18d7cb9be499/scratchpad'

const COMMON = `
CONTEXT. You are helping write the M1 section of the IGA Phase 2 evidence report (.claude/specs/P2-EVIDENCE.md). M1 is the backend of SPEC-iga-phase2-graph.md (S2-S6 plus the §7 proofs), built on local branch graph. The reader is Aditya, the engineer who wrote the spec and reviews this milestone: they know the spec deeply and want exact, checkable evidence -- what was built, what proves it, what was decided where the spec was silent or wrong, what is still open. No marketing, no hedging, no repetition. Match the tone and density of the existing M0 report (.claude/specs/P2-EVIDENCE.md).

HARD RULES.
- The repo is READ-ONLY for you: main checkout ${REPO}, branch graph, HEAD 9248549. Read-only git commands (log, show, grep, diff, ls-files) are fine. Never edit, commit, stash, checkout, merge or push.
- Do NOT run go test, go build, docker, psql or anything that touches the database or loads the CPU: a load-test measurement is running on this machine and must not be skewed. Reading files and git/grep are fine.
- Write ONLY the file(s) this prompt names, under ${EV}/.
- Accuracy: every test name, commit SHA, decision number, file path and spec line you cite must exist -- check with grep/git before citing. A claim you cannot confirm from code or git is written "reported, not re-verified" with its source. Never invent counts.
- Keep these placeholders verbatim where they belong; they are filled later: {{SUITE_TOTALS}} (final test counts at graph HEAD), {{LOAD_RESULTS}} (the load suite re-run on the merged code), {{REGRESSION}} (whole-repo comparison against pre-Phase-2 base 0e75ad7).

SOURCES.
- Spec: ${REPO}/.claude/specs/SPEC-iga-phase2-graph.md (§6 M1 scope S2-S6; §7 proofs: §7.1 E1-E16, the B1-B24 proofs, §7.4 what evidence records).
- Decisions: ${REPO}/.claude/specs/P2-DECISIONS.md, D-1..D-106, each provisional for Aditya; *Raise:* marks the ones to raise.
- History: git log --first-parent graph 7bdee07..HEAD (7bdee07 = M0). Each work item's branch is m1/<key>; merges are "Merge branch 'm1/<key>' into graph". Post-merge fixes are the non-merge first-parent commits.
- Agent reports: ${SH}/wave_reports.md (Waves A and B: implement/review/fix report per item, with spec questions and mutation checks), ${SH}/wave_c_reports.md (Wave C bfk, bdb, contract, egates, load implement/review reports as JSON), ${SH}/egates_fix_report.md, ${SH}/load_fix_report.md, ${SH}/gap.md (gap analysis the build started from), ${SH}/audit.md (decisions audit).
- Load results: ${REPO}/tests/load/RESULTS.md (measured on m1/load 3a80c78 before the merge).
- Mutation logs: ${SH}/*mutation*, ${SP}/ (e.g. bdb/mutations.jsonl, egfix/mutations.jsonl and egfix/mut_*.log, contract/c2_mutations.log, class*_mutations*.log, idetail_mutation_results.*, s2*_mutations.log, lists3_mutations.log, evidence_mut/mutations.log, rdfix2/mutations.log, mutation_results.*).
- Work items. Wave A: trust (T3.4/T4.7), s3a (IAM collection T3.1/T3.3), s3b (workload collection T3.5-T3.8), s2 (T2.1-T2.4), class (classification T6.6), lists (lists and lookup T6.2/T6.8). Wave B: idetail, rdetail, wdetail (detail tabs), graph (traversal), evidence, changes (Changes and the D-26 single clock). Wave C: bfk (B9/B20 foreign keys), bdb (B-proofs against the database), contract (frozen-contract conformance), egates (E1-E16 backend halves), load (T6.10 10k fixture, §5.6 targets). Out of scope for M1: S7 console (Authsec-ui, Aditya's team), S8 real-AWS lab, Playwright, §9 production rehearsal, deploys.
`

const SECTIONS = [
  { key: 'delivered', file: 'delivered.md', prompt: `Write ${EV}/delivered.md with these parts:
(1) "What M1 delivered": one subsection per work item (all 17 above), each with: what it built (2-4 sentences, spec section refs), its branch and its merge commit on graph (short SHA from git log --first-parent), the principal tests that prove it (exact test function names, grep tests/ to confirm), and anything the merge or a post-merge commit had to fix (e.g. the D-57 partition-key fix after Wave A, the egates tests following D-96/D-98b in 9248549).
(2) "Reproduce": the commands in the M0 report's style for M1: docker container p2pg on localhost:55433 (user authsec / pw), databases iga_tpl (036 template), iga_int (integration, IGA_TEST_DSN), iga_test (tests/igagraph, TEST_DATABASE_URL, empty; the suite rebuilds public), iga_w_loadfx (load, IGA_LOAD_DSN, dedicated), IGA_CURSOR_SECRET if the tests read it (grep), the go test commands (-count=1 -p 1 -timeout 60m -run 'TestP2' ./tests/integration/; ./tests/igagraph/... ./internal/igagraph/... ./internal/igaread/...; bash scripts/ci-iga-isolation-check.sh; the load command from RESULTS.md). Then the placeholder line {{SUITE_TOTALS}}.
(3) "Decisions for review": a compact index of D-1..D-106, one line each (number, short title, Raise yes/no), with every Raise entry listed first as its own group. Then "Known schema defects": D-94 (workspace deletion RESTRICT), D-95 (B9/B20 with the 19 named §2.9 exemptions), and the 035/028 migration rollback defects raised at M0 and not fixed (see the M0 report). Note D-105 supersedes D-101's /graph half.
(4) "Not done": S7, S8, Playwright, §9 rehearsal, deploys (one line each, why), then the placeholder {{REGRESSION}} and the known pre-existing failures that are not ours (sqlite/cgo tests in internal/tokens and services; GCP tests needing a DB named "test"; controllers/shared needing postgres on :5432) marked "to be confirmed by {{REGRESSION}}".` },
  { key: 'traceability', file: 'traceability.md', prompt: `Write ${EV}/traceability.md: two tables.
(1) B1-B24: for each proof as the spec defines it (quote its one-line statement with the spec line number), the test(s) that prove it (exact function names and files; grep tests/integration and tests/igagraph for "B<n>" in names and comments, and read the tests to confirm they prove what the spec asks, not a weaker thing), and a status: proven / proven with a stated deviation (cite the D-n) / not proven (why). Include B9/B20's 19 named exemptions (D-95).
(2) E1-E16 (§7.1): for each gate, the backend half's test(s) (TestP2Egates*, plus others that carry part of it), what the backend half asserts, and status: backend half proven / console half is S7 (Aditya's team) / S8 real-AWS lab. Where a gate needs a console or real AWS, say exactly which part is left.
Then a short list of anything a proof or gate asks that NO test shows, if any. Do not claim anything the tests do not show.` },
  { key: 'mutations', file: 'mutations.md', prompt: `Write ${EV}/mutations.md: the mutation evidence. One row per mutation check reported anywhere in the sources (reports and mutation logs): item, file/function mutated (what the mutation did, in a few words), the test that caught it, and CAUGHT or MISSED. For each MISSED, what was done (a test added and re-checked, or accepted with reason). Group by work item; give per-item and total counts (caught / missed / missed-then-fixed). Where a report's claim is not in a log, mark it "reported". Include the mutation-safety incidents (agents that died mid-mutation left a mutation applied three times -- a flipped class service isolation guard, an egates project.go "pub != nil && false // MUTANT", a bdb loop mutating reconcile.go -- each found and restored before merge; see wave_reports.md and the fix reports) as a short note, since a reviewer should know they were checked for. Also note tests found passing for the wrong reason, if the reports mention any.` },
  { key: 'questions', file: 'questions.md', prompt: `Write ${EV}/questions.md: the spec-question triage. Collect EVERY spec question raised in the sources (roughly 110+ from Waves A/B in wave_reports.md, plus Wave C's in wave_c_reports.md and the two fix reports, plus the *Raise:* notes in P2-DECISIONS.md). Deduplicate (the same question raised by several items is one entry, citing all raisers). Triage each into:
(a) answered by a decision -- cite the D-n that answers it, and say in one line how;
(b) still open for Aditya -- state the question precisely and self-contained, with spec section and line refs, what we did provisionally (D-n) and what changes if they answer the other way;
(c) withdrawn / not a spec question (one-line reason).
Present (b) as a numbered list, most consequential first (schema/DDL and contract-shape questions before wording). Present (a) and (c) as compact tables. Give the counts of each.` },
]

const DRAFT_SCHEMA = { type: 'object', properties: {
  path: { type: 'string' }, summary: { type: 'string' },
  unconfirmed: { type: 'array', items: { type: 'string' } } }, required: ['path', 'summary', 'unconfirmed'] }
const VERIFY_SCHEMA = { type: 'object', properties: {
  path: { type: 'string' }, corrections: { type: 'array', items: { type: 'string' } },
  remaining_doubts: { type: 'array', items: { type: 'string' } }, verdict: { type: 'string' } },
  required: ['path', 'corrections', 'remaining_doubts', 'verdict'] }

const results = await pipeline(
  SECTIONS,
  s => agent(COMMON + `\nYOUR TASK.\n` + s.prompt + `\n\nReturn: the path you wrote, a 3-5 line summary with counts, and every claim you could not confirm.`,
    { label: 'draft:' + s.key, phase: 'Draft', schema: DRAFT_SCHEMA }),
  (d, s) => d && agent(COMMON + `\nYOUR TASK: adversarially verify ${EV}/${s.file}, a draft section written by another agent (its task was: ${s.prompt.slice(0, 400)}...). Assume it is wrong until checked. For EVERY cited test name, SHA, D-number, file path, spec line and count: check it with grep/git/read. For every claim that a test proves something, open the test and confirm it asserts that (not something weaker). Check completeness against the task (missing items, missing B/E numbers, missing questions or mutation rows). FIX the file in place: correct errors, add what is missing, downgrade what you cannot confirm to "reported, not re-verified". Do not rewrite for style. The drafter's own unconfirmed list: ${JSON.stringify(d.unconfirmed || []).slice(0, 3000)}.\n\nReturn: the path, every correction you made (one line each), doubts that remain, and a one-line verdict.`,
    { label: 'verify:' + s.key, phase: 'Verify', schema: VERIFY_SCHEMA }).then(v => ({ key: s.key, file: s.file, draft: d, verify: v })),
)

const ok = results.filter(Boolean)
log(`sections verified: ${ok.map(r => r.key).join(', ')}`)

const assembled = await agent(COMMON + `\nYOUR TASK: assemble the M1 report from the verified sections ${EV}/delivered.md, traceability.md, mutations.md and questions.md into ONE file, ${SH}/P2-EVIDENCE-M1-draft.md, to be appended after the M0 report in P2-EVIDENCE.md. Read the M0 report first and mirror its structure and voice: a "# P2 evidence — checkpoint M1" heading, a short opening (what M1 is, the graph HEAD 9248549, not pushed, stop for review), then numbered sections -- Reproduce; Suite totals ({{SUITE_TOTALS}}); Load results ({{LOAD_RESULTS}}, with the pre-merge RESULTS.md headline as context, labelled as measured on m1/load 3a80c78); What M1 delivered; B1-B24 and E1-E16 traceability; Mutation evidence; Deviations from the spec and why (drawn from the decisions and traceability); Found wrong in the spec; Questions for review (the open list first); Decisions index and known schema defects; Not done ({{REGRESSION}}). Remove duplication between sections; keep every fact, count and citation the verifiers left; do not add new claims. Keep the three placeholders verbatim. Verifier notes: ${JSON.stringify(ok.map(r => ({ key: r.key, verdict: r.verify && r.verify.verdict, doubts: r.verify && r.verify.remaining_doubts }))).slice(0, 6000)}.\n\nReturn: the path, its size in lines, the section list, and the doubts that remain.`,
  { label: 'assemble', phase: 'Assemble', schema: { type: 'object', properties: {
    path: { type: 'string' }, lines: { type: 'number' }, sections: { type: 'array', items: { type: 'string' } },
    remaining_doubts: { type: 'array', items: { type: 'string' } } }, required: ['path', 'lines', 'sections', 'remaining_doubts'] } })

return { sections: ok.map(r => ({ key: r.key, summary: r.draft && r.draft.summary, corrections: r.verify && r.verify.corrections, doubts: r.verify && r.verify.remaining_doubts, verdict: r.verify && r.verify.verdict })), assembled }
