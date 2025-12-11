# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it responsibly.

**Do NOT open a public issue for security vulnerabilities.**

Instead, please report security issues by emailing the maintainer or opening a private security advisory on GitLab.

### What to Include

When reporting a vulnerability, please include:

1. Description of the vulnerability
2. Steps to reproduce
3. Potential impact
4. Suggested fix (if any)

### Response Timeline

- We will acknowledge receipt within 48 hours
- We will provide an initial assessment within 7 days
- We will work with you to understand and resolve the issue

## Scope

This security policy applies to:

- All shell scripts in this repository
- Documentation that could lead to insecure practices
- Dependencies or external resources referenced

## Security Best Practices

When using these tools:

1. **Review scripts before running** - Always inspect shell scripts before execution
2. **Run with minimal privileges** - Don't run as root unless necessary
3. **Keep tools updated** - Pull the latest version regularly
4. **Verify checksums** - When downloading, verify file integrity

## Known Limitations

These tools are designed for detection and hardening, not prevention. They:

- Cannot detect zero-day malware variants
- May produce false positives in some environments
- Should be part of a broader security strategy, not a complete solution

## Acknowledgments

We appreciate responsible disclosure and will acknowledge security researchers who report valid vulnerabilities (with their permission).
