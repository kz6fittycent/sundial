#!/bin/sh
# Make debian/changelog and rpm/*.spec match Cargo.toml's version (CI runs this
# before building; the changes are not committed). A new version gets the
# changelog entry X.Y.Z-1~ppa1 and RPM release 1. Prints the version.
set -eu
cd "$(git rev-parse --show-toplevel)"
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
NAME=$(sed -n '1s/^\([^ ]*\) .*/\1/p' debian/changelog)
TOP=$(sed -n '1s/^[^ ]* (\([^)]*\)).*/\1/p' debian/changelog)
if [ "${TOP%-*}" != "$VER" ]; then
	{
		printf '%s (%s-1~ppa1) resolute; urgency=medium\n\n' "$NAME" "$VER"
		printf '  * New upstream release %s:\n    https://github.com/kz6fittycent/%s/releases/tag/v%s\n\n' "$VER" "$NAME" "$VER"
		printf ' -- kz6fittycent <jimmy.tigert@gmail.com>  %s\n\n' "$(LC_ALL=C date -R)"
		cat debian/changelog
	} > debian/changelog.new
	mv debian/changelog.new debian/changelog
fi
for SPEC in rpm/*.spec; do
	if ! grep -q "^Version: *$VER\$" "$SPEC"; then
		sed -i -e "s/^Version: .*/Version:        $VER/" -e "s/^Release: .*/Release:        1%{?dist}/" "$SPEC"
		sed -i "/^%changelog/a * $(LC_ALL=C date '+%a %b %d %Y') kz6fittycent <jimmy.tigert@gmail.com> - $VER-1\n- New upstream release.\n" "$SPEC"
	fi
done
echo "$VER"
