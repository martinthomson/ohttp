#!/usr/bin/env bash
# Apply an oss-scanner finding
# Usage: $0 <dir> [i]

set -e

d="$(realpath "${1%/}")"
i="${2:-1}"
p="${d}/patches/${i}.patch"
[[ -f "$p" ]] || ! echo "No patch found in $p"
n="${d##*/}"
[[ "$(ls "${d}/patches" | wc -l)" == 1 ]] || n="${n}-${i}"
t="$(git rev-parse --show-toplevel)"
w="$t/.oss-scanner/$n"

[[ "$(git rev-parse main)" == "$(git rev-parse @)" ]] || ! echo "Not on main"

cd "$t"
git pull
git worktree add -b "$n" "$w" main
cd "$w"

ln -s "$t/target" target
./pre-commit all
patch -p1 < "$p"

printf "\n\nReported by oss-scanner as $n" > "$w/.git/OSS_SCANNER"
git -C "$w" config commit.template ".git/OSS_SCANNER"

hash code && code "$w" -g "$d/REPORT.md"
