#!/bin/bash
# Builds the static binary bin/check_nwc_health. Commit the sources first, the
# binary shows the commit in -V. Local paths are not written to the binary.
set -e
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || { echo "there are uncommitted changes" >&2; exit 1; }
target=x86_64-unknown-linux-musl
export RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=$PWD=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo build --release --target $target --target-dir target/release-static
mkdir -p bin
cp target/release-static/$target/release/check_nwc_health bin/
if grep -aqF -e "$HOME" -e "$PWD" bin/check_nwc_health; then echo "local path in the binary" >&2; exit 1; fi
(cd bin && sha256sum check_nwc_health > check_nwc_health.sha256)
bin/check_nwc_health -V
