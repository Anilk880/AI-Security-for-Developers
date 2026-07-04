#!/usr/bin/env bash
# Builds the book manuscript into a single PDF using pandoc + weasyprint.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANUSCRIPT_DIR="$REPO_ROOT/manuscript"
OUTPUT_DIR="$REPO_ROOT/build/output"
OUTPUT_FILE="$OUTPUT_DIR/ai-security-for-developers.pdf"

# Point PATH/PYTHONPATH at wherever pandoc/weasyprint were installed for this
# project if they aren't already on the caller's PATH.
export PATH="$HOME/.local/bin:$PATH"

mkdir -p "$OUTPUT_DIR"

pandoc "$MANUSCRIPT_DIR"/*.md \
  --pdf-engine=weasyprint \
  --resource-path="$MANUSCRIPT_DIR:$MANUSCRIPT_DIR/images" \
  --syntax-highlighting=tango \
  --css="$REPO_ROOT/build/style.css" \
  --metadata title="AI Security for Developers" \
  --metadata subtitle="Building Secure LLM Applications from Scratch" \
  --metadata author="Anil Kumar  ·  anilkumar880@gmail.com" \
  --toc \
  --toc-depth=1 \
  -o "$OUTPUT_FILE"

echo "Built: $OUTPUT_FILE"
