# Project Handoff Document

**Last Updated:** 2025-12-11
**Status:** Stable, production-ready

## Project Overview

Security detection and hardening tools for the Shai-Hulud 2.0 npm supply chain worm (November 2025). Repository is public and ready for use across lab machines.

## Repository

- **GitLab:** https://gitlab.com/DrFrankieD2023/npm-security-tools
- **SSH:** `git@personal.gitlab.com:DrFrankieD2023/npm-security-tools.git`
- **Note:** Uses `personal.gitlab.com` SSH alias (see `~/.ssh/config`) for multi-account setup

## Tools Included

| Script | Purpose | Status |
|--------|---------|--------|
| `detect-shai-hulud.sh` | Scan for Shai-Hulud 2.0 IOCs | ✅ Working |
| `npm-hardening.sh` | Apply npm security settings | ✅ Working |
| `monitor-npm-network.sh` | Monitor network during npm ops | ✅ Working |
| `ci-security-check.sh` | CI/CD pipeline security checks | ✅ Working |

## Usage

```bash
# Clone (on new machines)
git clone https://gitlab.com/DrFrankieD2023/npm-security-tools.git
cd npm-security-tools
chmod +x *.sh

# Full scan (thorough, 6-15 minutes depending on cache size)
./detect-shai-hulud.sh

# Quick scan (skips ~/.cache, faster)
./detect-shai-hulud.sh --quick

# Scan specific directory
./detect-shai-hulud.sh --scan-path /path/to/projects

# Apply npm hardening
./npm-hardening.sh --apply
```

## Exit Codes

- `0` - Clean, no malware detected
- `1` - Warnings found, manual investigation recommended
- `2` - Critical IOCs found, immediate action required

## Known Issues & Solutions

### GNOME Tracker False Positives

**Issue:** On GNOME desktops, the Tracker3 search indexer may cache references to the detection script, causing false positives in `~/.cache/tracker3/`.

**Solution:**
1. The repo includes `.trackerignore` which prevents indexing
2. If false positives occur, reset the tracker index:
   ```bash
   tracker3 reset --filesystem
   ```

### GitHub CLI Not Installed

Check 5/7 (GitHub compromised repos) requires the `gh` CLI:
```bash
sudo apt install gh
gh auth login
```

### npm ignore-scripts

The scanner checks if `ignore-scripts` is enabled. To enable:
```bash
npm config set ignore-scripts true
```

Or run `./npm-hardening.sh --apply`

## What Shai-Hulud 2.0 Does

- Compromised 492+ packages (132M monthly downloads)
- Injects via `preinstall` scripts (`setup_bun.js`, `bun_environment.js`)
- Steals credentials using TruffleHog
- Exfiltrates to GitHub (creates repos with "Second Coming" description)
- Can infect up to 100 npm packages you maintain
- **Wipes home directory** if blocked from authenticating

## Detection Checks

1. Malicious files by name (`setup_bun.js`, `bun_environment.js`)
2. Malware installation directory (`~/.dev-env/`)
3. Suspicious strings in caches (shai-hulud, Second Coming, trufflehog)
4. Compromised preinstall scripts in `node_modules`
5. GitHub repos with malware markers (requires `gh` CLI)
6. Credential exfiltration artifacts (`contents.json`, etc.)
7. npm configuration status

## If Compromised

1. **Disconnect from network immediately**
2. Revoke npm tokens: `npm token list && npm token revoke <id>`
3. Revoke GitHub PATs: https://github.com/settings/tokens
4. Rotate SSH keys
5. Check unauthorized publishes: `npm access ls-packages`
6. Rotate cloud provider credentials

## References

- [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- [Wiz Research](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack)

## File Structure

```
npm-security-tools/
├── detect-shai-hulud.sh    # Main detection script
├── npm-hardening.sh        # npm config hardening
├── monitor-npm-network.sh  # Network monitoring
├── ci-security-check.sh    # CI/CD integration
├── README.md               # Public documentation
├── LICENSE                 # MIT License
├── CONTRIBUTING.md         # Contribution guidelines
├── CODE_OF_CONDUCT.md      # Community guidelines
├── SECURITY.md             # Security policy
├── .gitignore              # Git ignores
├── .trackerignore          # GNOME Tracker ignore
└── HANDOFF.md              # This file
```

## Development Notes

- Scripts use `set -euo pipefail` for safety
- grep exit codes handled with subshells to prevent script termination
- Large cache scans (2.6GB+ npm cache) take several minutes - this is expected
- Color output uses ANSI codes, works in most terminals

## Future Improvements

- [ ] Add yarn/pnpm specific checks
- [ ] Parallel scanning for faster full scans
- [ ] JSON output mode for CI integration
- [ ] Detection for new malware variants as they emerge
