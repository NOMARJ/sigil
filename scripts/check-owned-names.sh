#!/bin/sh
# Fail if a tracked file names an npm scope or GitHub owner NOMARK does not control.
# Someone else could publish there, and our own instructions would run their code.
# Owned: npm @nomarj and @nomark-ai, GitHub NOMARJ. History and research are exempt.
set -eu
cd "$(git rev-parse --show-toplevel)"
if git grep -nE '@nomark/|github(usercontent)?\.com[/:]nomark/' -- . \
  ':!archive' ':!*CHANGELOG.md' ':!docs/research' ':!scripts/check-owned-names.sh'; then
  echo "error: unowned package or repository name above" >&2
  exit 1
fi
echo "ok: no unowned package or repository names"
