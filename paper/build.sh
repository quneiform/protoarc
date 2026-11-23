#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

pandoc protoarc.md \
  --standalone \
  --to=latex \
  -o protoarc.tex

pdflatex -interaction=nonstopmode -halt-on-error protoarc.tex >/dev/null
pdflatex -interaction=nonstopmode -halt-on-error protoarc.tex >/dev/null

rm -f protoarc.aux protoarc.log protoarc.out protoarc.toc

echo "Built $(pwd)/protoarc.pdf"
pdfinfo protoarc.pdf | grep -E '^(Pages|Page size):'
