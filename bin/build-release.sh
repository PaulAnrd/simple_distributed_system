#!/usr/bin/env bash
# Builds a release of clusterd for Linux: the executables for x86_64 and
# for aarch64 (64-bit ARM, such as a Raspberry Pi 4 or 5) machines, linked
# statically so that each runs on any distribution of its kind, whatever
# its C library. The result is in dist/:
#
#   dist/clusterd-<version>/                the release, as it unpacks
#       clusterd                            runs the one for this machine
#       clusterd-<version>-linux-x86_64
#       clusterd-<version>-linux-aarch64
#       SHA256SUMS
#   dist/clusterd-<version>-linux.tar.gz    the same, as one file
#   dist/clusterd-<version>-linux.tar.gz.sha256
#
# On the head, `./clusterd init` (or `./clusterd service install`) from the
# unpacked release keeps both executables in its data directory, and
# `clusterd join` then copies to each machine the one that runs there.
#
# Runs on Linux or macOS. Needs, besides Rust: zig (https://ziglang.org),
# which compiles the C parts of clusterd — its cryptography and SQLite —
# and links the result, for either kind of machine from any machine; and
# the Rust targets x86_64-unknown-linux-musl and aarch64-unknown-linux-musl
# (`rustup target add ...`). It checks for each and says what is missing.
# .github/workflows/release.yml runs it for every version tag.
#
# ZIG names the zig to use if it is not on the PATH; DIST, where to put the
# result instead of dist/. CARGO_TARGET_DIR is honoured as cargo does.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$VERSION" ] || { echo "no version found in Cargo.toml" >&2; exit 1; }
ARCHES=(x86_64 aarch64)
ZIG="${ZIG:-zig}"
DIST="${DIST:-$ROOT/dist}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

missing=0
if ! ZIG_PATH=$(command -v "$ZIG"); then
  echo "missing: zig (https://ziglang.org/download/), on the PATH or named by ZIG" >&2
  missing=1
fi
installed_targets=$(rustup target list --installed 2>/dev/null || true)
for arch in "${ARCHES[@]}"; do
  if ! grep -qx "$arch-unknown-linux-musl" <<<"$installed_targets"; then
    echo "missing: the Rust target $arch-unknown-linux-musl (rustup target add $arch-unknown-linux-musl)" >&2
    missing=1
  fi
done
[ "$missing" = 0 ] || { echo "see the top of $0 for what it needs" >&2; exit 1; }

if command -v sha256sum >/dev/null; then
  sha256() { sha256sum "$@"; }
else
  sha256() { shasum -a 256 "$@"; }
fi

RELEASE="clusterd-$VERSION"
OUT="$DIST/$RELEASE"
# A fresh directory for this version: what is in it is what is released.
if [ -e "$OUT" ]; then
  echo "$OUT is there already; move it away first" >&2
  exit 1
fi
mkdir -p "$OUT"

# Between cargo and zig: the C compiler and the linker for each kind of
# machine are zig, told the target in its own words. The Rust name of the
# target, which the C build passes along as --target=, is dropped: zig
# does not know it. Kept with the build output, and rewritten each time.
WRAPPERS="$TARGET_DIR/zig-wrappers"
mkdir -p "$WRAPPERS"
for arch in "${ARCHES[@]}"; do
  cat >"$WRAPPERS/cc-$arch" <<EOF
#!/bin/sh
for arg do
  shift
  case "\$arg" in
    --target=*) continue ;;
  esac
  set -- "\$@" "\$arg"
done
exec "$ZIG_PATH" cc -target $arch-linux-musl "\$@"
EOF
  chmod 755 "$WRAPPERS/cc-$arch"
done
printf '#!/bin/sh\nexec "%s" ar "$@"\n' "$ZIG_PATH" >"$WRAPPERS/ar"
chmod 755 "$WRAPPERS/ar"

names=()
for arch in "${ARCHES[@]}"; do
  target="$arch-unknown-linux-musl"
  lower=$(tr '-' '_' <<<"$target")
  upper=$(tr 'a-z-' 'A-Z_' <<<"$target")
  echo "--- building for $arch"
  # zig brings the C library and the start-up code; Rust is told not to
  # bring its own as well, or the program would have both.
  env "CC_$lower=$WRAPPERS/cc-$arch" "AR_$lower=$WRAPPERS/ar" \
    "CARGO_TARGET_${upper}_LINKER=$WRAPPERS/cc-$arch" \
    "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-self-contained=no" \
    cargo build --release --locked --target "$target" -p clusterd
  name="clusterd-$VERSION-linux-$arch"
  cp "$TARGET_DIR/$target/release/clusterd" "$OUT/$name"
  chmod 755 "$OUT/$name"
  names+=("$name")
done

cat >"$OUT/clusterd" <<EOF
#!/bin/sh
# Runs the clusterd of this release that is for this machine.
here=\$(dirname "\$0")
case "\$(uname -s)-\$(uname -m)" in
  Linux-x86_64 | Linux-amd64) arch=x86_64 ;;
  Linux-aarch64 | Linux-arm64) arch=aarch64 ;;
  *)
    echo "clusterd $VERSION has no executable for \$(uname -s) \$(uname -m)" >&2
    exit 1
    ;;
esac
exec "\$here/clusterd-$VERSION-linux-\$arch" "\$@"
EOF
chmod 755 "$OUT/clusterd"

(cd "$OUT" && sha256 clusterd "${names[@]}" >SHA256SUMS)
# The archive holds the files and nothing about where they were made: no
# owner, and none of macOS's own attributes, which GNU tar warns about
# when it unpacks them (COPYFILE_DISABLE keeps macOS's tar from adding
# ._ files as well).
if tar --version 2>/dev/null | grep -q "GNU tar"; then
  owner=(--owner=0 --group=0 --numeric-owner)
else
  owner=(--uid 0 --gid 0 --uname root --gname root)
fi
COPYFILE_DISABLE=1 tar --no-xattrs "${owner[@]}" \
  -czf "$DIST/$RELEASE-linux.tar.gz" -C "$DIST" "$RELEASE"
(cd "$DIST" && sha256 "$RELEASE-linux.tar.gz" >"$RELEASE-linux.tar.gz.sha256")

echo "--- done"
ls -l "$OUT" "$DIST/$RELEASE-linux.tar.gz"
