# refineid-unix

Unix/Linux/BSD CLI, GUI, and PKCS#11 integration for national electronic
identity cards.

## Hard stops (zero exceptions)

- **Worktrees only:** never edit the main checkout or put worktrees
  under `/tmp`; use `../wt/refineid-unix-<topic>` ([agent-worktrees.md](doc/process/agent-worktrees.md)).
- **No credential transport:** PIN1, PIN2, PUK, and CAN never travel over
  any network (including RAPP; host uses `CKF_PROTECTED_AUTHENTICATION_PATH`;
  [credential-custody.md](https://github.com/refineid/refineid-core/blob/main/doc/security/credential-custody.md)).
- **Zero credential logging:** never log or format PIN1, PIN2, PUK, CAN,
  candidate lengths, non-digit bytes, or offsets anywhere. Debug builds
  report type/case names only through the single debug error sink
  (`syslog(3)` + GUI error list); release builds contain no error sink
  or logging code.
- **Strict fixture anonymization & public hygiene:** never put real
  readers/ATRs (`Synthetic Card Reader` / `3b00`), real MACs
  (`02:00:00:00:00:01`), real IPs (RFC 5737 / `2001:db8::/32`), live
  hostnames/SSIDs/paths/serials, private repo names, or credentials in
  code, fixtures, commits, PRs, issues, logs, or screenshots.
- **No gate bypass:** enable hooks once (`script/install-githook.sh`,
  `core.hooksPath=script/githook`); never `--no-verify` or weaken checks.

## Engineering and CLI

- **CLI contract** ([doc/command-line.md](doc/command-line.md)):
  `refineid` lists everyday commands, `refineid expert` advanced ones;
  unambiguous prefixes work (`refineid doc s`), scripts/docs spell
  commands out; silent on success (`-v`/`--verbose` for detail,
  `-V`/`--version` only for version, no banners); keep `refineid(1)`,
  help text, `cli/completion.rs`, and `packaging/zsh/_refineid` in sync
  (`cargo test -p refineid-client regenerate_zsh_completion -- --ignored`).
- **Types, STPA & no backwards compat:** follow `refineid-core`
  [refinement-types.md](https://github.com/refineid/refineid-core/blob/main/doc/architecture/refinement-types.md)
  (no magic numbers), size STPA to the change, and delete replaced
  code/APIs in the same change.
- **Toolchain & style:** Rust stays on `stable`; `refineid-core` git deps
  track `main`. ASCII-only source, `Copyright YEAR Petri Koistinen` on
  new files, comments describe present behavior only. Verify claims
  against primary specs ([doc/references.md](doc/references.md)).

## Workflow and review

- **Roles, issues & review:** follow [working-method.md](doc/process/working-method.md)
  (keep byte-identical across the 5 active repos). Only the front agent
  writes to the issue tracker (judgment call, not a reflex; search open
  issues first; discuss ambiguous findings with the owner or file clear
  out-of-scope defects directly). Independent review uses a distinct
  training organization via [.agents/skills/deep-code-review/SKILL.md](.agents/skills/deep-code-review/SKILL.md).
- **Commits & integration:** imperative commits, no attribution trailers.
  Front agent runs `script/agent-housekeeping.sh --clean` before/after
  write tasks, opens PRs, and squash-merges once local hooks, required
  review, and any hardware acceptance pass (GitHub Nix builds are
  portability coverage, not a merge gate).
