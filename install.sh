#!/bin/sh
set -eu
cd "$(dirname "$0")"
command -v cargo >/dev/null || { echo 'Install stable Rust and Cargo first.' >&2; exit 1; }
command -v cc >/dev/null || { echo 'Install a C compiler first.' >&2; exit 1; }
prefix=${PREFIX:-"$HOME/.local"}
cargo install --locked --path . --root "$prefix" --bin btrfs-map-recover
"$prefix/bin/btrfs-map-recover" --version
printf 'Installed in %s/bin. Add this directory to PATH if necessary.\n' "$prefix"
