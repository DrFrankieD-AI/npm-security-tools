# Contributing to npm Security Tools

Thank you for your interest in contributing to npm Security Tools! This project aims to help developers protect themselves from npm supply chain attacks.

## How to Contribute

### Reporting Bugs

If you find a bug, please open an issue with:

1. A clear, descriptive title
2. Steps to reproduce the issue
3. Expected behavior vs actual behavior
4. Your environment (OS, bash version, npm version)
5. Any relevant logs or error messages

### Suggesting Enhancements

Feature requests are welcome! Please open an issue with:

1. A clear description of the feature
2. The problem it solves or use case it addresses
3. Any implementation ideas you have

### Submitting Changes

1. **Fork the repository** and create your branch from `main`
2. **Make your changes** following the coding standards below
3. **Test your changes** thoroughly
4. **Commit your changes** with a clear, descriptive message
5. **Push to your fork** and submit a pull request

### Pull Request Process

1. Ensure your code follows the project's coding standards
2. Update the README.md if you've added new features or changed behavior
3. Add yourself to the contributors list if you'd like
4. Your PR will be reviewed and merged once approved

## Coding Standards

### Shell Scripts

- Use `#!/bin/bash` shebang
- Include `set -euo pipefail` for strict error handling
- Add descriptive comments for complex logic
- Use meaningful variable names (uppercase for constants, lowercase for locals)
- Quote variables to prevent word splitting: `"$variable"`
- Use `[[ ]]` for conditionals (bash-specific, more robust)
- Include usage information and help text
- Handle errors gracefully with informative messages

### Script Structure

```bash
#!/bin/bash
# ==========================================================================
# Script Name
# ==========================================================================
# Brief description of what the script does.
#
# Usage: ./script.sh [options]
# ==========================================================================

set -euo pipefail

# Constants
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Functions
usage() {
    echo "Usage: $0 [options]"
    # ...
}

main() {
    # Main logic here
}

main "$@"
```

### Commit Messages

- Use the present tense ("Add feature" not "Added feature")
- Use the imperative mood ("Move cursor to..." not "Moves cursor to...")
- Keep the first line under 72 characters
- Reference issues and PRs when relevant

Example:
```
Add typosquatting detection for common packages

- Check for misspellings of lodash, express, moment, etc.
- Add configurable package list for custom checks
- Update documentation with new feature

Fixes #123
```

## Adding New Detections

When adding new malware detection capabilities:

1. **Document the threat** - Include references to security advisories
2. **Add specific IOCs** - File names, hashes, patterns, etc.
3. **Minimize false positives** - Be specific in pattern matching
4. **Test thoroughly** - Ensure no false positives on clean systems
5. **Update the README** - Document what the new detection covers

### IOC Format

When adding new Indicators of Compromise:

```bash
# Known malicious file hashes (SHA256)
# Source: [URL to security advisory]
KNOWN_HASHES=(
    "hash1"  # Description
    "hash2"  # Description
)
```

## Testing

Before submitting:

1. Run each script with `--help` to verify usage info works
2. Test on a clean system to check for false positives
3. Test on different bash versions if possible (4.x, 5.x)
4. Verify scripts work on both Linux and macOS where applicable

### Test Environment

```bash
# Check bash version
bash --version

# Run shellcheck for linting (if available)
shellcheck *.sh

# Test individual scripts
./detect-shai-hulud.sh --scan-path /tmp/test-dir
./npm-hardening.sh  # Dry run
./ci-security-check.sh /path/to/npm/project
```

## Community

- Be respectful and inclusive
- Help others learn and grow
- Focus on constructive feedback
- See our [Code of Conduct](CODE_OF_CONDUCT.md)

## Questions?

Feel free to open an issue for any questions about contributing.

Thank you for helping make the npm ecosystem safer!
