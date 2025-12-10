# npm Security Tools

Detection and mitigation tools for npm supply chain attacks, specifically targeting the **Shai-Hulud 2.0** worm (November 2025).

## Background

Shai-Hulud 2.0 is a self-propagating npm worm that:
- Compromised 492+ packages (132M monthly downloads)
- Affected organizations including Zapier, ENS Domains, PostHog, Postman
- Steals credentials via TruffleHog and exfiltrates to GitHub
- Can infect up to 100 npm packages you maintain
- **Wipes home directory** if it cannot authenticate

## Quick Start

```bash
# Make executable
chmod +x detect-shai-hulud.sh

# Run scan on home directory
./detect-shai-hulud.sh

# Scan specific path
./detect-shai-hulud.sh --scan-path /path/to/projects
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean - no malware detected |
| 1 | Warnings found - manual investigation recommended |
| 2 | Critical IOCs found - immediate action required |

## What It Detects

1. **Malicious files**: `setup_bun.js`, `bun_environment.js`
2. **Known malware hashes**: SHA256 verification against known variants
3. **Malware directories**: `~/.dev-env/` (self-hosted runner installation)
4. **Suspicious cache entries**: References to Shai-Hulud, TruffleHog patterns
5. **Compromised preinstall scripts**: In `node_modules/*/package.json`
6. **GitHub compromise markers**: Repos with "Second Coming" description
7. **Credential exfiltration artifacts**: `contents.json`, `environment.json`, `cloud.json`

## If Compromised

1. **Disconnect from network immediately**
2. Revoke npm tokens: `npm token list` then `npm token revoke <id>`
3. Revoke GitHub PATs: https://github.com/settings/tokens
4. Rotate SSH keys
5. Check for unauthorized publishes: `npm access ls-packages`
6. Rotate cloud provider credentials

## Prevention

Add to your `~/.npmrc`:

```ini
ignore-scripts=true
```

Then manually run scripts after review:

```bash
npm ci --ignore-scripts
npm rebuild
```

## References

- [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- [Wiz Research](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack)
- [Unit42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [Elastic Security](https://www.elastic.co/blog/shai-hulud-worm-2-0-updated-response)

## License

MIT
