#!/usr/bin/env bash
# Apply an oss-scanner finding
# Usage: $0 <dir> [i]

set -e

d="${1%/}"
i="${2:-1}"
p="${d}/patches/${i}.patch"
[[ -f "$p" ]] || ! echo "No patch found in \$1/patches"
n="${d##*/}"
[[ "$(ls "${d}/patches" | wc -l)" == 1 ]] || n="${n}-${i}"

cd "$(git rev-parse --git-dir)"
git switch main
git pull
git switch -c "$n" main
patch -p1 < "$p"