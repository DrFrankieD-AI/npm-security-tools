# npm Security Tools

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Contributions Welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg)](CONTRIBUTING.md)
![Made with Bash](https://img.shields.io/badge/Made%20with-Bash-1f425f.svg)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-blue)
![Detects](https://img.shields.io/badge/Detects-GlassWorm%20%7C%20CanisterWorm%20%7C%20Shai--Hulud-red)

Zero-dependency detection and mitigation tools for npm supply chain attacks. Targets **Shai-Hulud 2.0** (November 2025), **CanisterWorm** (March 2026), and **GlassWorm** (March 2026).

## Install

```bash
# npx (zero-install, recommended)
npx npm-security-tools scan

# Global install
npm install -g npm-security-tools

# Or clone directly
git clone https://gitlab.com/DrFrankieD2023/npm-security-tools.git
cd npm-security-tools && chmod +x *.sh
```

## Quick Start

```bash
# Run ALL scanners at once
npx npm-security-tools scan

# Individual scanners
npx npm-security-tools detect-shai-hulud
npx npm-security-tools detect-canisterworm
npx npm-security-tools detect-glassworm

# JSON output (for CI/CD pipelines)
npx npm-security-tools scan --format json

# Harden npm config
npx npm-security-tools harden --apply

# CI/CD security gate
npx npm-security-tools ci-check /path/to/project

# Or use the bash scripts directly
./detect-glassworm.sh --quick --format json
./ci-security-check.sh .
```

## Why This Tool?

Most npm security tools (Socket, Snyk) check packages **before** install. This toolkit checks if your system is **already compromised** - critical for incident response when you can't trust your local Node.js runtime. Zero dependencies, pure bash + standard Unix utilities.

## Threats Detected

### Shai-Hulud 2.0 (November 2025)

A self-propagating npm worm that:
- Compromised 492+ packages (132M monthly downloads)
- Affected Zapier, ENS Domains, PostHog, Postman
- Steals credentials via TruffleHog, exfiltrates to GitHub
- Can infect up to 100 npm packages you maintain
- **Wipes home directory** if it cannot authenticate

### CanisterWorm (March 2026)

A supply chain attack by **TeamPCP** that:
- Exploited stolen npm tokens to compromise 47+ packages
- Uses **postinstall hooks** as infection vector
- Deploys Python backdoors with **ICP blockchain canister** C2
- Establishes persistence via systemd user service ("pgmon")
- Self-propagates by harvesting npm tokens from infected machines
- Affected scopes: `@EmilGroup`, `@opengov`, `@teale.io`, `@airtm`, `@pypestream`

### GlassWorm (March 2026)

A cross-ecosystem worm targeting npm, VS Code, Open VSX, and GitHub:
- Compromised 433+ components across multiple ecosystems
- Uses **invisible Unicode** (Private Use Area characters) to encode payloads
- Payloads are invisible in all editors and code review tools
- **Solana blockchain** as dead-drop C2 (untakeable infrastructure)
- **Google Calendar** as fallback C2 channel
- Deploys multi-stage RAT stealing crypto wallets, SSH keys, CI/CD tokens
- AI-generated cover commits to evade code review
- Affected packages: `@aifabrix/miso-client`, `@iflow-mcp/watercrawl-watercrawl-mcp`

## Tools Included

| Script | npx Command | Purpose |
|--------|-------------|---------|
| `detect-shai-hulud.sh` | `npx npm-security-tools detect-shai-hulud` | Scan for Shai-Hulud 2.0 IOCs |
| `detect-canisterworm.sh` | `npx npm-security-tools detect-canisterworm` | Scan for CanisterWorm IOCs |
| `detect-glassworm.sh` | `npx npm-security-tools detect-glassworm` | Scan for GlassWorm IOCs |
| `npm-hardening.sh` | `npx npm-security-tools harden` | Apply npm security hardening |
| `monitor-npm-network.sh` | `npx npm-security-tools monitor` | Monitor network during npm ops |
| `ci-security-check.sh` | `npx npm-security-tools ci-check` | CI/CD pipeline security checks |

## JSON Output

All detection scripts support `--format json` for programmatic consumption:

```bash
./detect-glassworm.sh --format json
```

```json
{
  "scanner": "detect-glassworm",
  "version": "1.1.0",
  "timestamp": "2026-03-24T15:00:00Z",
  "scan_path": "/home/user",
  "status": "clean",
  "summary": {
    "critical": 0,
    "warnings": 0,
    "total_findings": 0
  },
  "findings": []
}
```

Status values: `clean`, `warning`, `critical`

## detect-shai-hulud.sh

Scans for Shai-Hulud 2.0 indicators:

1. **Malicious files**: `setup_bun.js`, `bun_environment.js`
2. **Known malware hashes**: SHA256 verification against 7 known variants
3. **Malware directories**: `~/.dev-env/`
4. **Suspicious cache entries**: Shai-Hulud, TruffleHog patterns
5. **Compromised preinstall scripts**: In `node_modules/*/package.json`
6. **GitHub compromise markers**: Repos with "Second Coming" description
7. **Credential exfiltration artifacts**: `contents.json`, `environment.json`, `cloud.json`

## detect-canisterworm.sh

Scans for CanisterWorm indicators:

1. **Systemd persistence**: `pgmon.service` in `~/.config/systemd/user/`
2. **Python backdoor processes**: With ICP canister connections
3. **ICP canister C2 references**: Known canister ID `tdtqy-oyaaa-aaaae-af2dq-cai`
4. **Compromised packages**: From known compromised scopes
5. **Malicious postinstall hooks**: Backdoor patterns in scripts
6. **npm token theft indicators**: Token exfiltration signs
7. **Active C2 connections**: ICP infrastructure communication

## detect-glassworm.sh

Scans for GlassWorm indicators:

1. **Invisible Unicode payloads**: Private Use Area characters (U+FE00-U+FE0F, U+E0100-U+E01EF) in JS/TS files
2. **Known compromised packages**: `@aifabrix/miso-client`, `@iflow-mcp/watercrawl-watercrawl-mcp`
3. **Malicious VS Code extensions**: 72+ known malicious extension IDs
4. **GlassWorm markers**: Marker variable `lzcdrtfxyqiplpd`, persistence file `~/init.json`
5. **Solana blockchain C2**: Solana RPC calls in non-crypto packages
6. **Google Calendar fallback C2**: Calendar API references used as dead drop
7. **eval+Buffer decode patterns**: `eval(Buffer.from(...).toString('utf-8'))`

## npm-hardening.sh

Applies security hardening (8 checks):

- `ignore-scripts=true` - Disable automatic lifecycle script execution
- `strict-ssl=true` - Enforce SSL certificate validation
- `audit-level=moderate` - Set minimum audit severity level
- `package-lock=true` - Ensure lockfile generation
- **Token security audit** - Review npm tokens for overly broad permissions
- **2FA enforcement** - Check authentication settings
- **Credential exposure check** - Ensure tokens aren't committed to git

## monitor-npm-network.sh

Real-time network monitoring during npm operations:

```bash
./monitor-npm-network.sh npm install     # Monitor a command
./monitor-npm-network.sh --watch         # Continuous monitoring (60s)
./monitor-npm-network.sh --watch 300     # Monitor for 5 minutes
```

Flags suspicious connections to:
- `ic0.app`, `icp0.io` (CanisterWorm ICP blockchain C2)
- `raw.githubusercontent.com` (payload delivery)
- `pastebin.com`, `webhook.site` (exfiltration/C2)
- `ngrok.io`, `pipedream.net`, `burpcollaborator.net`

Monitors Node, npm, **and Python** processes (CanisterWorm uses Python backdoors).

## ci-security-check.sh

10-step CI/CD security gate:

```yaml
# GitLab CI
security-check:
  stage: test
  script:
    - npx npm-security-tools ci-check .
  allow_failure: false
```

```yaml
# GitHub Actions
- name: npm Security Check
  run: npx npm-security-tools ci-check .
```

Checks: lockfile integrity, lifecycle scripts, Shai-Hulud IOCs, CanisterWorm IOCs, GlassWorm IOCs (invisible Unicode + compromised packages), npm audit, typosquatting, suspicious dependencies, size anomalies.

## Scan Modes

All detection scripts support:

```bash
# Full scan (thorough, may take 10-15 minutes)
./detect-shai-hulud.sh

# Quick scan (faster, skips deep scanning)
./detect-shai-hulud.sh --quick

# Scan specific directory
./detect-shai-hulud.sh --scan-path /path/to/project

# JSON output
./detect-shai-hulud.sh --format json
```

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
3. Revoke ALL npm tokens
4. Rotate all credentials (npm, GitHub, cloud providers)
5. Audit published packages: `npm access ls-packages`
6. Report to npm: npm@npmjs.com

### GlassWorm

1. **Disconnect from network immediately**
2. Uninstall malicious VS Code extensions:
   ```bash
   code --uninstall-extension <extension-id>
   ```
3. Remove persistence: `rm -f ~/init.json`
4. Check Chrome extensions (GlassWorm installs a keylogging extension)
5. Revoke ALL tokens and credentials
6. Check crypto wallets for unauthorized transactions
7. Scan VS Code extensions: `grep -rP '[\x{FE00}-\x{FE0F}]' ~/.vscode/extensions/`

## Requirements

- Bash 4.0+
- Standard Unix utilities (find, grep, ss)
- npm (for hardening and audit features)
- Optional: GitHub CLI (`gh`) for repo scanning
- Optional: `jq` for JSON parsing in CI checks
- Optional: `lsof` for detailed process network info

## Contributing

Contributions welcome! See [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

See our [Security Policy](SECURITY.md). Do not open public issues for vulnerabilities.

## References

- [Datadog Security Labs - Shai-Hulud](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- [Wiz Research](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack)
- [Unit42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [Elastic Security](https://www.elastic.co/blog/shai-hulud-worm-2-0-updated-response)
- [The Hacker News - CanisterWorm](https://thehackernews.com/2026/03/trivy-supply-chain-attack-triggers-self.html)
- [The Hacker News - GlassWorm](https://thehackernews.com/2026/03/glassworm-supply-chain-attack-abuses-72.html)
- [Aikido Security - GlassWorm Returns](https://www.aikido.dev/blog/glassworm-returns-unicode-attack-github-npm-vscode)
- [Truesec - GlassWorm Analysis](https://www.truesec.com/hub/blog/glassworm-self-propagating-vscode-extension)

## License

MIT License - see [LICENSE](LICENSE).
