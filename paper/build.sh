#!/usr/bin/env bash
set -euo pipefail

export PATH="/Library/TeX/texbin:/opt/homebrew/bin:$PATH"
cd "$(dirname "$0")"

pandoc protoarc.md \
  --standalone \
  --to=latex \
  -o protoarc.tex

pdflatex -interaction=nonstopmode -halt-on-error protoarc.tex >/dev/null
pdflatex -interaction=nonstopmode -halt-on-error protoarc.tex >/dev/null

rm -f protoarc.aux protoarc.log protoarc.out protoarc.toc

echo "Built $(pwd)/protoarc.pdf"
if command -v pdfinfo >/dev/null 2>&1; then
  pdfinfo protoarc.pdf | grep -E '^(Pages|Page size):'
else
  mdls -name kMDItemNumberOfPages protoarc.pdf 2>/dev/null || true
fi
