# AGENTS.md

Read [DESIGN.md](DESIGN.md) before designing features, changing architecture, or checking product requirements and milestones.

## Git

### Branches

- Naming: `<type>/<kebab-slug>` (e.g., `feat/clash-client`, `fix/dns-timeout`, `chore/agents-md`).
- Allowed `<type>`: `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `ci`.
- Workflow: implement features and bug fixes on dedicated branches merged into `main`. Direct commits to `main` are allowed for small tweaks and documentation edits.

### Commits

- Format: Conventional Commits in English — `<type>(<scope>): <description>` (`<scope>` is optional; e.g., `feat(clash): add proxy delay probe`, `chore: initial commit`).
- Allowed `<type>`: `feat`, `fix`, `refactor`, `perf`, `docs`, `test`, `build`, `ci`, `chore`.
- Subject: imperative mood, lowercase, no trailing period.
- Scope each commit to one logical change.

## Agent skills

### Issue tracker

Issues and specs are tracked in GitHub Issues (`godovdm/vpn-monitor`) via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role triage vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root, created lazily). See `docs/agents/domain.md`.
