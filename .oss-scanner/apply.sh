#!/usr/bin/env bash
# Apply an oss-scanner finding
# Usage: $0 <dir> [i]

set -e

d="${1%/}"
i="${2:-1}"
p="$(realpath "${d}/patches/${i}.patch")"
[[ -f "$p" ]] || ! echo "No patch found in $p"
n="${d##*/}"
[[ "$(ls "${d}/patches" | wc -l)" == 1 ]] || n="${n}-${i}"

[[ "$(git rev-parse main)" == "$(git rev-parse @)" ]] || ! echo "Not on main"

cd "$(git rev-parse --show-toplevel)"
git pull
git worktree add -b "$n" "$n" main
cd "$n"
patch -p1 < "$p"