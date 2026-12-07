#!/usr/bin/env bash
# Build the zip to upload in the BTP cockpit (Applications > Deploy Application), from the
# committed files only: never the working folder, which may hold .env, venv or notes.
# The cockpit ignores .cfignore, so the same paths are left out here.
#   scripts/build_btp_zip.sh            -> dist/s4-mcp-btp.zip from HEAD
#   scripts/build_btp_zip.sh <commit>   -> from that commit or tag
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
REF="${1:-HEAD}"
[ -z "$(git status --porcelain --untracked-files=no -- server.py src requirements.txt runtime.txt manifest.yml Procfile)" ] \
  || echo "Note: you have uncommitted changes; the zip holds $REF as committed, without them."
mkdir -p dist
OUT="dist/s4-mcp-btp.zip"
rm -f "$OUT"
PATHS=(server.py src requirements.txt runtime.txt Procfile manifest.yml)
git archive --format=zip -o "$OUT" "$REF" -- "${PATHS[@]}"
echo "Built $OUT from $(git rev-parse --short "$REF"): $(git ls-tree -r --name-only "$REF" -- "${PATHS[@]}" | wc -l | tr -d ' ') files."
echo "Upload it in the cockpit with manifest.yml (docs/BTP_DEPLOY.md, step 3)."
