# Project Handoff Document

**Last Updated:** 2026-03-24
**Status:** Active development, PR #1 pending merge

## Project Overview

Zero-dependency detection and mitigation tools for npm supply chain attacks. Targets three threats: **Shai-Hulud 2.0** (November 2025), **CanisterWorm** (March 2026), and **GlassWorm** (March 2026). Pure bash + standard Unix utilities.

Distributed via: npx, Homebrew, curl|bash installer, git clone, and GitHub Actions.

## Repositories

- **GitHub (primary):** https://github.com/DrFrankieD-AI/npm-security-tools
- **GitLab (mirror):** https://gitlab.com/DrFrankieD2023/npm-security-tools
- **Homebrew tap:** https://github.com/DrFrankieD-AI/homebrew-npm-security-tools
- **Git identity:** `DrFrankieD2023` / `DrFrankieD2023@users.noreply.gitlab.com` (repo-local config)
- **Remotes:** `origin` = GitHub, `gitlab` = GitLab
- **GitLab SSH:** Uses `gitlab.com` (was `personal.gitlab.com` alias, check `~/.ssh/config`)

## Current State

### Branch: `feature/actions-freshness-provenance-homebrew`
- **PR #1:** https://github.com/DrFrankieD-AI/npm-security-tools/pull/1 (open, needs merge)
- Contains: GitHub Action, check-package-freshness.sh, check-provenance.sh, install.sh, Homebrew formula, updated package.json (v1.2.0), updated README

### What's on `main` (merged):
- CanisterWorm detection (Phase 1)
- GlassWorm detection + JSON output + npm package wrapper (Phase 2, merged from `feature/glassworm-json-npm-package`)

### Pending after PR merge:
- [ ] **Merge PR #1** on GitHub
- [ ] **npm publish** - package.json v1.2.0 is ready but not published to npmjs.com
- [ ] **Push to GitLab mirror** - `git push gitlab main` after merge
- [ ] **Terminal demo GIF** - high-impact for README (use VHS or asciinema)
- [ ] **Marketing/launch**: Show HN post, tl;dr sec submission, awesome-nodejs PR, Dev.to blog post, Reddit posts (r/node, r/netsec, r/javascript)
- [ ] **GitLab CI mirror** - optional automatic sync from GitHub to GitLab

## Tools (8 scripts)

| Script | npx Command | Purpose | Status |
|--------|-------------|---------|--------|
| `detect-shai-hulud.sh` | `detect-shai-hulud` | Scan for Shai-Hulud 2.0 IOCs | Working |
| `detect-canisterworm.sh` | `detect-canisterworm` | Scan for CanisterWorm IOCs | Working |
| `detect-glassworm.sh` | `detect-glassworm` | Scan for GlassWorm IOCs | Working |
| `npm-hardening.sh` | `harden` | Apply npm security settings (8 steps) | Working |
| `monitor-npm-network.sh` | `monitor` | Monitor network during npm ops | Working |
| `ci-security-check.sh` | `ci-check` | CI/CD pipeline security checks (10 steps) | Working |
| `check-package-freshness.sh` | `freshness` | Flag recently published packages | Working (in PR) |
| `check-provenance.sh` | `provenance` | Verify package provenance/signatures | Working (in PR) |

## Architecture

### Shared Output Library (`lib/output.sh`)
All detection scripts source this library for consistent text/JSON dual output.

Key functions: `parse_format_flag`, `finding`, `step_msg`, `step_ok`, `output_results`

**Important pattern:** Variable scope fix - must use `eval "$(parse_format_flag "$@")"` (not `REMAINING=$(parse_format_flag "$@")`) because subshells don't propagate variable assignments.

### npm Package (`bin/`)
Thin Node.js wrappers following the ShellCheck model. `bin/cli.js` is the main entry point routing subcommands to bash scripts via `execFileSync` (no shell injection).

### GitHub Action (`action.yml`)
Composite action with inputs: `scan-path`, `mode`, `format`, `quick`. Output: `status`.

## File Structure

```
npm-security-tools/
├── bin/
│   ├── cli.js                    # Main CLI entry (subcommand router)
│   ├── detect-shai-hulud.js      # Thin wrapper
│   ├── detect-canisterworm.js    # Thin wrapper
│   ├── detect-glassworm.js       # Thin wrapper
│   ├── npm-hardening.js          # Thin wrapper
│   ├── monitor-npm-network.js    # Thin wrapper
│   ├── ci-security-check.js      # Thin wrapper
│   ├── check-package-freshness.js # Thin wrapper
│   └── check-provenance.js       # Thin wrapper
├── lib/
│   └── output.sh                 # Shared output library (text/JSON)
├── detect-shai-hulud.sh          # Shai-Hulud 2.0 scanner (7 steps)
├── detect-canisterworm.sh        # CanisterWorm scanner (7 steps)
├── detect-glassworm.sh           # GlassWorm scanner (7 steps)
├── npm-hardening.sh              # npm config hardening (8 steps)
├── monitor-npm-network.sh        # Network monitoring
├── ci-security-check.sh          # CI/CD checks (10 steps)
├── check-package-freshness.sh    # Package age checking
├── check-provenance.sh           # Provenance verification
├── action.yml                    # GitHub Actions composite action
├── install.sh                    # curl|bash installer
├── package.json                  # npm package (v1.2.0)
├── .npmignore                    # npm publish exclusions
├── README.md                     # Public documentation
├── LICENSE                       # MIT License
├── CONTRIBUTING.md               # Contribution guidelines
├── CODE_OF_CONDUCT.md            # Community guidelines
├── SECURITY.md                   # Security policy
├── .gitignore                    # Git ignores
├── .trackerignore                # GNOME Tracker ignore
└── HANDOFF.md                    # This file
```

## Threats Detected

### Shai-Hulud 2.0 (November 2025)
- 492+ compromised packages (132M monthly downloads)
- Injects via preinstall scripts (setup_bun.js, bun_environment.js)
- Steals credentials via TruffleHog, exfils to GitHub
- Can infect up to 100 npm packages you maintain
- **Wipes home directory** if blocked

### CanisterWorm (March 2026)
- TeamPCP group, 47+ compromised packages via stolen npm tokens
- Postinstall hooks as infection vector
- Python backdoors with **ICP blockchain canister** C2 (tdtqy-oyaaa-aaaae-af2dq-cai)
- systemd user service persistence ("pgmon")
- Affected scopes: @EmilGroup, @opengov, @teale.io, @airtm, @pypestream

### GlassWorm (March 2026)
- 433+ components across npm, VS Code, Open VSX, GitHub
- **Invisible Unicode** (PUA characters) to encode payloads
- **Solana blockchain** dead-drop C2 (untakeable infrastructure)
- **Google Calendar** fallback C2 channel
- Multi-stage RAT stealing crypto wallets, SSH keys, CI/CD tokens
- AI-generated cover commits to evade code review

## Usage

```bash
# npx (recommended)
npx npm-security-tools scan
npx npm-security-tools scan --format json
npx npm-security-tools detect-glassworm --quick

# Direct
./detect-shai-hulud.sh --quick --format json
./check-package-freshness.sh --min-age 24
./check-provenance.sh --format json

# GitHub Action
# uses: DrFrankieD-AI/npm-security-tools@main
```

## Exit Codes

- `0` - Clean, no issues detected
- `1` - Warnings found, manual investigation recommended
- `2` - Critical IOCs found, immediate action required

## Known Issues & Solutions

### GNOME Tracker False Positives
`.trackerignore` prevents indexing. If false positives occur: `tracker3 reset --filesystem`

### GitHub CLI Not Installed
Some checks require `gh` CLI: `sudo apt install gh && gh auth login`

### npm ignore-scripts
Enable: `npm config set ignore-scripts true` or `./npm-hardening.sh --apply`

## Development Notes

- Scripts use `set -euo pipefail` for safety
- grep exit codes handled with subshells to prevent script termination
- All scripts pass `bash -n` syntax checks
- All JS files pass `node -c` syntax checks
- Color output uses ANSI codes, works in most terminals
- GitHub has 12 topics set for discoverability

## Development History

1. **Initial release** - Shai-Hulud detection, hardening, monitoring, CI checks
2. **Phase 1** (370231a) - CanisterWorm detection, expanded hardening (5->8 steps), expanded CI (8->10 steps), ICP domain monitoring
3. **Phase 2** (34c08c0, merged) - GlassWorm detection, shared output lib, JSON output mode, npm package wrapper with CLI
4. **Phase 3** (c5aa597, PR #1) - GitHub Action, package freshness, provenance checks, Homebrew tap, install script, GitHub migration
