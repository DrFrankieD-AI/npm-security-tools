# npm Security Tools

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Contributions Welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg)](CONTRIBUTING.md)

Detection and mitigation tools for npm supply chain attacks, targeting **Shai-Hulud 2.0** (November 2025) and **CanisterWorm** (March 2026).

## Background

### Shai-Hulud 2.0 (November 2025)

A self-propagating npm worm that:
- Compromised 492+ packages (132M monthly downloads)
- Affected organizations including Zapier, ENS Domains, PostHog, Postman
- Steals credentials via TruffleHog and exfiltrates to GitHub
- Can infect up to 100 npm packages you maintain
- **Wipes home directory** if it cannot authenticate

### CanisterWorm (March 2026)

A supply chain attack attributed to **TeamPCP** that:
- Exploited stolen npm tokens to compromise 47+ packages across multiple scopes
- Uses **postinstall hooks** as the initial infection vector
- Deploys Python backdoors that contact **ICP blockchain canisters** for C2
- Establishes persistence via systemd user service ("pgmon")
- Self-propagates by harvesting npm tokens from infected machines
- Uses decentralized C2 (canister controller can swap payload URLs at will)
- Affected scopes: `@EmilGroup`, `@opengov`, `@teale.io`, `@airtm`, `@pypestream`

## Tools Included

| Script | Purpose |
|--------|---------|
| `detect-shai-hulud.sh` | Scan systems for Shai-Hulud 2.0 IOCs |
| `detect-canisterworm.sh` | Scan systems for CanisterWorm IOCs |
| `npm-hardening.sh` | Apply security hardening to npm config |
| `monitor-npm-network.sh` | Monitor network activity during npm operations |
| `ci-security-check.sh` | CI/CD pipeline security checks |

## Quick Start

```bash
# Clone the repository
git clone https://gitlab.com/DrFrankieD2023/npm-security-tools.git
cd npm-security-tools

# Make all scripts executable
chmod +x *.sh

# Scan for Shai-Hulud 2.0
./detect-shai-hulud.sh

# Scan for CanisterWorm
./detect-canisterworm.sh

# Scan specific directory
./detect-shai-hulud.sh --scan-path /path/to/projects
./detect-canisterworm.sh --scan-path /path/to/projects

# Apply npm hardening (dry run)
./npm-hardening.sh

# Apply npm hardening (for real)
./npm-hardening.sh --apply

# Monitor npm install network activity
./monitor-npm-network.sh npm install

# Run CI/CD security check
./ci-security-check.sh /path/to/project
```

## Requirements

- Bash 4.0+
- Standard Unix utilities (find, grep, ss)
- npm (for hardening and audit features)
- Optional: GitHub CLI (`gh`) for repo scanning
- Optional: `jq` for JSON parsing in CI checks
- Optional: `lsof` for detailed process network info

## detect-shai-hulud.sh

Scans for Shai-Hulud 2.0 indicators of compromise:

1. **Malicious files**: `setup_bun.js`, `bun_environment.js`
2. **Known malware hashes**: SHA256 verification against known variants
3. **Malware directories**: `~/.dev-env/` (self-hosted runner installation)
4. **Suspicious cache entries**: References to Shai-Hulud, TruffleHog patterns
5. **Compromised preinstall scripts**: In `node_modules/*/package.json`
6. **GitHub compromise markers**: Repos with "Second Coming" description
7. **Credential exfiltration artifacts**: `contents.json`, `environment.json`, `cloud.json`

### Scan Modes

```bash
# Full scan (recommended) - thorough, may take 10-15 minutes
./detect-shai-hulud.sh

# Quick scan - skips ~/.cache, faster but less thorough
./detect-shai-hulud.sh --quick

# Scan specific directory
./detect-shai-hulud.sh --scan-path /path/to/projects
```

**Note:** The full scan includes `~/.cache` which can be large. This is intentional - security scanning should be thorough. The `--quick` flag is available for repeated checks but a full scan is recommended at least once.

## detect-canisterworm.sh

Scans for CanisterWorm indicators of compromise:

1. **Systemd persistence**: Checks for `pgmon.service` in `~/.config/systemd/user/`
2. **Python backdoor processes**: Detects suspicious Python processes with ICP connections
3. **ICP canister C2 references**: Scans files for known malicious canister IDs (e.g., `tdtqy-oyaaa-aaaae-af2dq-cai`)
4. **Compromised packages**: Detects packages from known compromised scopes
5. **Malicious postinstall hooks**: Identifies postinstall scripts with backdoor patterns
6. **npm token theft indicators**: Checks for token exfiltration signs
7. **Active C2 connections**: Monitors network connections for ICP communication

```bash
# Full scan
./detect-canisterworm.sh

# Quick scan - only checks npm/node_modules paths
./detect-canisterworm.sh --quick

# Scan specific project
./detect-canisterworm.sh --scan-path /path/to/project
```

## npm-hardening.sh

Applies security best practices to npm configuration:

- `ignore-scripts=true` - Disable automatic lifecycle script execution
- `strict-ssl=true` - Enforce SSL certificate validation
- `audit-level=moderate` - Set minimum audit severity level
- `package-lock=true` - Ensure lockfile is always generated
- **Token security audit** - Reviews npm tokens for overly broad permissions
- **2FA enforcement** - Checks authentication settings
- **Credential exposure check** - Ensures tokens aren't committed to git

## monitor-npm-network.sh

Real-time network monitoring during npm operations:

```bash
# Monitor a specific command
./monitor-npm-network.sh npm install

# Continuous monitoring for 60 seconds
./monitor-npm-network.sh --watch

# Monitor for 5 minutes
./monitor-npm-network.sh --watch 300
```

Flags suspicious connections to:
- `raw.githubusercontent.com` (payload delivery)
- `pastebin.com`, `hastebin.com` (data exfil)
- `ngrok.io`, `webhook.site` (C2 channels)
- `ic0.app`, `icp0.io` (CanisterWorm ICP blockchain C2)
- `pipedream.net`, `hookbin.com`, `burpcollaborator.net` (exfiltration)

Also monitors Python processes alongside Node/npm (CanisterWorm deploys Python backdoors).

## ci-security-check.sh

CI/CD pipeline integration for pre-deployment security checks:

```yaml
# GitLab CI example
security-check:
  stage: test
  script:
    - ./ci-security-check.sh .
  allow_failure: false
```

```yaml
# GitHub Actions example
- name: npm Security Check
  run: ./ci-security-check.sh .
```

Checks include:
- Lockfile presence and integrity
- Suspicious lifecycle scripts (preinstall/postinstall)
- Shai-Hulud specific IOCs
- CanisterWorm IOCs (compromised scopes, ICP canister refs)
- npm audit vulnerabilities
- Typosquatting detection
- Git-based dependency warnings
- Package size anomalies
- Compromised package references in lockfile

### Exit Codes (all scanners)

| Code | Meaning |
|------|---------|
| 0 | Clean - no issues detected |
| 1 | Warnings found - manual investigation recommended |
| 2 | Critical IOCs found - immediate action required |

## If Compromised

### Shai-Hulud 2.0

1. **Disconnect from network immediately**
2. Revoke npm tokens: `npm token list` then `npm token revoke <id>`
3. Revoke GitHub PATs: https://github.com/settings/tokens
4. Rotate SSH keys
5. Check for unauthorized publishes: `npm access ls-packages`
6. Rotate cloud provider credentials

### CanisterWorm

1. **Disconnect from network immediately**
2. Stop and remove persistence:
   ```bash
   systemctl --user stop pgmon
   systemctl --user disable pgmon
   rm ~/.config/systemd/user/pgmon.service
   pkill -f pgmon
   ```
3. Revoke ALL npm tokens: `npm token list && npm token revoke <id>`
4. Rotate all credentials (npm, GitHub, cloud providers)
5. Audit published packages for unauthorized versions: `npm access ls-packages`
6. Report compromised packages to npm: npm@npmjs.com

**Important:** CanisterWorm uses decentralized ICP canisters for C2. The canister controller can push new payloads at any time. Full credential rotation is essential even after cleanup.

## Contributing

Contributions are welcome! Please read our [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md) before submitting a pull request.

### Ways to Contribute

- Report bugs or suggest features via issues
- Add detection for new malware variants
- Improve documentation
- Add support for additional package managers (yarn, pnpm)
- Write tests

## Security

For security concerns, please see our [Security Policy](SECURITY.md). Do not open public issues for security vulnerabilities.

## References

- [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- [Wiz Research](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack)
- [Unit42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [Elastic Security](https://www.elastic.co/blog/shai-hulud-worm-2-0-updated-response)
- [The Hacker News - CanisterWorm](https://thehackernews.com/2026/03/trivy-supply-chain-attack-triggers-self.html)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
