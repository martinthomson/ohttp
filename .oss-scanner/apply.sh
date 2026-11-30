#!/usr/bin/env bash
# Apply an oss-scanner finding
# Usage: $0 <dir> [i]

set -e

d="$(realpath "${1%/}")"
i="${2:-1}"
p="${d}/patches/${i}.patch"
[[ -f "$p" ]] || ! echo "No patch found in $p"
n="${d##*/}"
printf "\n\nReported by oss-scanner as $n" > "$d/COMMIT_TEMPLATE"

[[ "$(ls "${d}/patches" | wc -l)" == 1 ]] || n="${n}-${i}"
t="$(git rev-parse --show-toplevel)"
w="$d/worktree"

g="$(git rev-parse --git-common-dir)"
h="$g/hooks/prepare-commit-msg"
[[ -e "$h" ]] || { cd "$g/hooks"; ln -s ../../.oss-scanner/prepare-commit-msg; }

[[ "$(git rev-parse main)" == "$(git rev-parse @)" ]] || ! echo "Not on main"

cd "$t"
git pull
git worktree add -b "$n" "$w" main
cd "$w"

ln -s "$t/target" target
./pre-commit all
patch -p1 < "$p" || true

hash code && code "$w" -g "$d/REPORT.md"
