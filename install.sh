#!/bin/bash
# ==========================================================================
# npm-security-tools installer
# ==========================================================================
# Usage: curl -fsSL https://raw.githubusercontent.com/DrFrankieD-AI/npm-security-tools/main/install.sh | bash
# ==========================================================================

set -euo pipefail

REPO="DrFrankieD-AI/npm-security-tools"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
BRANCH="main"

echo "Installing npm-security-tools..."
echo ""

# Create install directory if needed
mkdir -p "$INSTALL_DIR"

# Download scripts
SCRIPTS=(
    "detect-shai-hulud.sh"
    "detect-canisterworm.sh"
    "detect-glassworm.sh"
    "npm-hardening.sh"
    "monitor-npm-network.sh"
    "ci-security-check.sh"
    "check-package-freshness.sh"
    "check-provenance.sh"
)

BASE_URL="https://raw.githubusercontent.com/$REPO/$BRANCH"

# Download shared library first
mkdir -p "$INSTALL_DIR/lib"
curl -fsSL "$BASE_URL/lib/output.sh" -o "$INSTALL_DIR/lib/output.sh"

# Download scripts
for script in "${SCRIPTS[@]}"; do
    echo "  Downloading $script..."
    curl -fsSL "$BASE_URL/$script" -o "$INSTALL_DIR/$script"
    chmod +x "$INSTALL_DIR/$script"
done

echo ""
echo "Installed to $INSTALL_DIR"
echo ""

# Check if install dir is in PATH
if [[ ":$PATH:" != *":$INSTALL_DIR:"* ]]; then
    echo "Add this to your shell profile to use the tools:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    echo ""
fi

echo "Usage:"
echo "  detect-shai-hulud.sh          # Scan for Shai-Hulud 2.0"
echo "  detect-canisterworm.sh        # Scan for CanisterWorm"
echo "  detect-glassworm.sh           # Scan for GlassWorm"
echo "  ci-security-check.sh .        # CI/CD security gate"
echo "  check-package-freshness.sh .  # Check package ages"
echo "  check-provenance.sh .         # Verify provenance"
echo ""
echo "Done!"
