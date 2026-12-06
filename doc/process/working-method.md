# Working method

Shared workflow for the five active RefineID repositories
(`refineid-core`, `refineid-apple`, `refineid-android`, `refineid-unix`,
`refineid-windows`). Keep all five copies byte-identical. Each repo's
`AGENTS.md` gives its exact commands and local rules.

## Assurance over ceremony

- **Invariants (zero exceptions):** PINs, PUKs, and CAN never travel
  over any network; PIN/PUK/CAN data, candidate lengths, and character
  offsets are never logged; unconditional rules in `AGENTS.md` bind
  equally.
- **Required assurance:** the repo's gate floor for the change scope,
  independent review when required below, STPA sized to the change when
  a control structure is touched, and real-hardware acceptance before
  merging card-mutating or retry-consuming changes (plus any other
  hardware acceptance required by `AGENTS.md`).
- **Default practices:** briefs and delegation can be simplified for
  self-evident, low-risk work. Worktrees are never skipped — never edit
  the main checkout directly.
- **Owner-decided changes:** apply faithfully, verify the diff contains
  nothing else, and land once the review tier passes. Escalate before
  acting only if the request violates an invariant or spec.
  Hook-maintained lockfile/version-stamp refreshes are expected side
  effects, not scope expansion.

## Feedback and issues

- Feedback comes from real-device testing, dev-build error logs
  (release builds log nothing), commit/push hooks (CI reports after
  merge; never bypass hooks), review, and STPA
  ([stpa.md](https://github.com/refineid/refineid-core/blob/main/doc/stpa.md),
  [stpa-rapp.md](https://github.com/refineid/refineid-core/blob/main/doc/security/stpa-rapp.md)).
- **Issues are a judgment call, not a reflex.** Never file issues for
  the current branch's own unmerged changes (fix them in the branch) or
  speculative ideas. Search open issues first. Discuss ambiguous
  findings with the owner at the next checkpoint or handoff; for clear,
  confirmed, out-of-scope defects worth tracking, the front agent may
  file or update an issue directly and link it in the handoff.
  Implementation agents report findings in their handoff instead of
  writing to the tracker.
- **Disagreement is feedback:** if a request conflicts with a spec, say
  so honestly before coding. Good design leads (update and merge the
  spec first). Usable beats strict; no privacy theatre beyond protocol
  requirements.

## Roles

- **Owner:** sets product direction, approves major scope/design shifts,
  and tests on real hardware.
- **Front agent:** talks with the owner, decomposes work (or executes
  small/tightly coupled changes directly without a brief), verifies
  worker diffs, runs review, handles integration/installation, and
  manages issue-tracker writes.
- **Implementation agent:** executes one brief in its own worktree
  (`../wt/<repo>-<topic>` on `<topic>`), runs gates by hand, and
  reports exact commands/results and observed problems. Does not
  commit, push, open PRs, merge, review, file issues, or install
  (commit/push on the task branch only under an explicit owner order).
  Stops after two failed attempts at the same problem without new
  evidence (or four total) rather than weakening checks.

**Briefs** (when delegating): quote the owner's words, state goal,
authority/spec refs, constraints/allowed files, worktree/branch/base,
verify commands, acceptance criteria, stop conditions, and required
evidence.

**Front-agent integration rules:**
- Verify worker diffs and git state directly — never trust reports alone.
- Hardware acceptance (for card-mutating or retry-consuming changes, or
  where `AGENTS.md` requires it) blocks merge — never merge first and
  file a follow-up.
- Announce in chat before merging anything beyond the brief (new flags,
  defaults, exit codes, machine steps) or any new user-visible state.
- Squash-merge without rebasing onto `main` first; compose the squash
  body explicitly (no stray trailers; include `Self-reviewed:` for
  self-reviewed changes). Remove worktree and branch in separate steps
  after merge is confirmed; never copy or delete signing secrets.
- Install merged `main` on the owner's devices when a shipped app
  changes (where `AGENTS.md` defines install).
- Serialize overlapping edits to the same files. Ask the owner one
  question at a time and continue unblocked work meanwhile.

## Review

Choose the tier from the complete change's effect, error consequences,
and what automated checks establish. Only the front agent may close by
self-review.

- **Self-review:** bounded, directly verifiable low-risk changes (e.g.,
  link/typo fixes, routine unchanged-feature version refreshes). Add a
  `Self-reviewed:` line in the squash body.
- **Focused review:** one economical reviewer at ordinary effort for a
  bounded question.
- **Deep review:** semantic changes to credential custody, trust,
  cryptography, signing, card retries, protocol/cross-platform
  contracts, security boundaries, release integrity, agent authority or
  review gates, or risky concurrency/state machines. Use one strong
  reviewer.

Independent reviewers must come from a **training organization distinct
from every AI author of the diff** (skip unknown provenance; respect
quota/spending limits; stop and report if unavailable). Run one
reviewer at a time. Check every finding, explain rejections in the PR
or handoff, and verify fixes. Only run another model on a revised diff
if fixes materially change the design or leave an open consequential
question — never run parallel reviews on an unchanged diff. Record the
review tier and reason in one sentence in the PR or handoff.

## Public hygiene and what is kept

- Never put credentials, PIN/PUK/CAN data or candidate lengths, card
  secrets, personal data, persistent device IDs, private workspace
  paths, private repo names, or other vendors' middleware names in
  repositories, commits, PRs, issues, logs, screenshots, or fixtures.
  Use synthetic test identities and redact logs.
- RefineID has no security embargo policy; security findings may be
  public, except working exploit detail for an unfixed flaw (tell the
  owner privately).
- **Kept:** specs (`doc/protocols/`), current-state design docs, the
  STPA record, `news.md` (one-line index, newest first), PR
  descriptions, and issues.
- **Not kept:** chat, briefs, and agent transcripts — capture anything
  lasting in the kept artifacts above.
