#!/usr/bin/env bash
# Regenerate data/wappalyzer.json, the bundled default rule set, from the
# latest community-maintained Wappalyzer rules merged with techscan's own
# data/technologies.json. Run it after editing data/technologies.json too.
#
#   scripts/update-rules.sh            # latest upstream
#   scripts/update-rules.sh <commit>   # a specific upstream commit
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
upstream="https://github.com/enthec/webappanalyzer.git"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [[ $# -ge 1 ]]; then
  git clone --quiet --filter=blob:none "$upstream" "$work/webappanalyzer"
  git -C "$work/webappanalyzer" checkout --quiet "$1"
else
  git clone --quiet --depth 1 "$upstream" "$work/webappanalyzer"
fi

cd "$repo_root"
cargo run --quiet --release -- import-wappalyzer "$work/webappanalyzer" -o data/wappalyzer.json
echo "Updated data/wappalyzer.json; rebuild to embed it."
