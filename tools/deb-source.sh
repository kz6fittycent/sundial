#!/bin/sh
# Build the Debian source package for the PPA (Launchpad builds the binaries).
# Run in the dev container from the repo: devbox tools/deb-source.sh [-k KEYID]
# The upstream tarball is the committed tree plus vendor/ (all Rust crates), because
# Launchpad builders have no network. Output: ../deb-out/ (or $OUT).
set -eu
KEY=""
[ "${1:-}" = "-k" ] && KEY=$2
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
NAME=$(dpkg-parsechangelog -S Source)
UPSTREAM=$(dpkg-parsechangelog -S Version | sed 's/-[^-]*$//')
grep -q "^version = \"$UPSTREAM\"" Cargo.toml || { echo "Cargo.toml is not version $UPSTREAM" >&2; exit 1; }
OUT=${OUT:-$(dirname "$ROOT")/deb-out}
WORK=$OUT/$NAME-$UPSTREAM
rm -rf "$WORK" && mkdir -p "$OUT"
git archive --prefix="$NAME-$UPSTREAM/" HEAD | tar -x -C "$OUT"
# debian/ from the working tree: CI writes the changelog entry without committing.
rm -rf "$WORK/debian" && cp -a debian "$WORK/"
# cargo vendor prints the source replacement (crates.io and any git crates);
# debian/rules points it at the unpacked vendor/.
(cd "$WORK" && cargo vendor --locked --versioned-dirs vendor > .cargo-vendor.toml)
# The orig tarball leaves debian/ out; dpkg-source adds it as debian.tar.xz.
tar -C "$OUT" --exclude="$NAME-$UPSTREAM/debian" --sort=name --owner=0 --group=0 --numeric-owner \
	-cJf "$OUT/${NAME}_$UPSTREAM.orig.tar.xz" "$NAME-$UPSTREAM"
cd "$WORK"
if [ -n "$KEY" ]; then
	dpkg-buildpackage -S -sa -d -k"$KEY"
else
	dpkg-buildpackage -S -sa -d -us -uc
fi
ls -l "$OUT"
