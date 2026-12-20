#!/usr/bin/env bash
# The files of a dnsreconcile release, made by the release run (`cidr release build`; the tests ran on the commit): one
# static x86_64 Linux executable (musl, linked by the toolchain's own rust-lld, so no C toolchain is involved for the target),
# named dnsreconcile-v<version>-x86_64-unknown-linux-musl. The version and the output directory come from the release run;
# promotion adds SHA256SUMS.
set -euo pipefail
: "${CIDR_RELEASE_DIR:?run by cidr release build}"
: "${CIDR_RELEASE_VERSION:?run by cidr release build}"
: "${CIDR_RELEASE_PROGRAM:?run by cidr release build}"
target=x86_64-unknown-linux-musl
# cidr hands one program per build (`CIDR_RELEASE_PROGRAM` is that program's name in .ci/release.toml); only it is built.
[ "$CIDR_RELEASE_PROGRAM" = "dnsreconcile" ] || { echo "CIDR_RELEASE_PROGRAM=$CIDR_RELEASE_PROGRAM names no released program" >&2; exit 1; }
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$root" archive HEAD:dnsreconcile | tar -x -C "$work"
export CARGO_TARGET_DIR="$work/target"
# No compiler cache or wrapper of the job's environment may touch the release's bytes: the same commit must give the same file on any
# machine (a rebuild by a reviewer compares the checksum).
export RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' CARGO_BUILD_RUSTC_WRAPPER='' CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=''
# The runner slot's cache profile sets CARGO_INCREMENTAL=1, which lays the code out differently: the release is never incremental.
export CARGO_INCREMENTAL=0

# The locked sources are fetched first, so that every directory the build reads from exists when the path prefixes are listed below
# (a cargo home that has never built this tree holds none of them yet, and its paths would stay in the binary).
(cd "$work" && cargo fetch --locked --target "$target")

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Build paths end up in panic messages: map every local prefix to a neutral one, so the binary names no machine.
remap=(--remap-path-prefix="$work=/src" --remap-path-prefix="$sysroot=/rustc")
for src in "$cargo_home"/registry/src/*/ "$cargo_home"/git/checkouts/; do
  [ -d "$src" ] && remap+=(--remap-path-prefix="${src%/}=/cargo")
done
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$sysroot/lib/rustlib/$host/bin/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C strip=symbols ${remap[*]}"
# cc provides what the `ring` build script needs on the build host; the target is pure Rust.
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-cc}"
export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$work=/src -ffile-prefix-map=${cargo_home}=/cargo"

grep -q "^version = \"$CIDR_RELEASE_VERSION\"$" "$work/Cargo.toml" || { echo "Cargo.toml does not say version $CIDR_RELEASE_VERSION" >&2; exit 1; }
# The toolchain is part of what the checksum means: say which one made this file.
rustc -vV >&2
cd "$work"
cargo build --locked --release --target "$target"

out="$CIDR_RELEASE_DIR/dnsreconcile-v${CIDR_RELEASE_VERSION}-$target"
install -m 0755 "$CARGO_TARGET_DIR/$target/release/dnsreconcile" "$out"
# The release file must be a static binary that runs anywhere, name no build path, and answer with its usage.
file -b "$out" | grep -q 'static' || { echo "dnsreconcile is not statically linked: $(file -b "$out")" >&2; exit 1; }
if grep -a -q -E "$work|$cargo_home|$sysroot" "$out"; then echo "a build path is left in dnsreconcile" >&2; exit 1; fi
env -i "$out" --help >/dev/null || { echo "dnsreconcile --help failed" >&2; exit 1; }
