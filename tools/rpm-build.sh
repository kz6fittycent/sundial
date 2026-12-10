#!/bin/sh
# Build the Fedora RPM in a throwaway Fedora LXD container (run on the host).
# Needs the source tarball from `devbox tools/deb-source.sh` in ../deb-out/.
# Usage: tools/rpm-build.sh [FEDORA_RELEASE]   (default 45). Output: ../deb-out/
set -eu
REL=${1:-45}
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
SPEC=$(ls rpm/*.spec)
NAME=$(sed -n 's/^Name: *//p' "$SPEC")
VERSION=$(sed -n 's/^Version: *//p' "$SPEC")
OUT=$(dirname "$ROOT")/deb-out
TARBALL=$OUT/${NAME}_$VERSION.orig.tar.xz
[ -f "$TARBALL" ] || { echo "missing $TARBALL: run devbox tools/deb-source.sh first" >&2; exit 1; }
C=$NAME-rpmbuild-$$
lxc launch -q "images:fedora/$REL" "$C"
trap 'lxc delete --force "$C" >/dev/null 2>&1 || true' EXIT
until lxc exec "$C" -- sh -c 'getent hosts fedoraproject.org >/dev/null'; do sleep 2; done
lxc exec "$C" -- dnf install -y -q rpm-build 'dnf-command(builddep)' >/dev/null
lxc exec "$C" -- mkdir -p /root/rpmbuild/SOURCES /root/rpmbuild/SPECS
lxc file push -q "$TARBALL" "$C/root/rpmbuild/SOURCES/"
lxc file push -q "$SPEC" "$C/root/rpmbuild/SPECS/"
lxc exec "$C" -- dnf builddep -y -q "/root/rpmbuild/SPECS/$(basename "$SPEC")" >/dev/null
lxc exec "$C" -- rpmbuild -ba "/root/rpmbuild/SPECS/$(basename "$SPEC")" > "$OUT/$NAME-rpmbuild.log" 2>&1 ||
	{ tail -30 "$OUT/$NAME-rpmbuild.log"; exit 1; }
for f in $(lxc exec "$C" -- sh -c 'ls /root/rpmbuild/RPMS/*/*.rpm'); do
	lxc file pull -q "$C$f" "$OUT/"
done
ls -l "$OUT"/"$NAME"-*.rpm
