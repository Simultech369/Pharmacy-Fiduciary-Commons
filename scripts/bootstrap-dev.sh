#!/usr/bin/env bash
# Vendor-neutral local contributor & auditor bootstrap script for Pharmacy Fiduciary Commons.
# Installs reproducible Node dependencies and (when Python 3 is present) the formal Z3
# and Slither static-analysis packages used in `.github/workflows/test.yml`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[1/3] Checking git submodules (tools/council)..."
if [ -f ".gitmodules" ] && [ ! -f "tools/council/pbm_rebate_formal_invariants.py" ]; then
  git submodule update --init --recursive
fi

echo "[2/3] Installing reproducible Node.js dependencies (npm ci)..."
npm ci --no-audit --no-fund

if command -v python3 >/dev/null 2>&1; then
  echo "[3/3] Installing Python formal & static analyzer packages (Z3, Slither, Council helpers)..."
  python3 -m pip install --no-input --quiet pytest z3-solver slither-analyzer pydantic requests PyNaCl || \
    echo "WARN: pip install skipped (use a virtualenv if PEP 668 externally-managed-environment is enforced)."
else
  echo "[3/3] python3 not found; skipping optional Z3/Slither packages."
fi

echo "Bootstrap complete. Try: npm run demo:local && npm test"
