#!/bin/sh
# Sign source packages from tools/deb-source.sh for a PPA upload. Runs on the
# host (where the key is), not in the dev container: what debsign does, with only
# gpg and python3. Usage: tools/deb-sign.sh KEYID FILE_source.changes...
# GPG_OPTS adds gpg options (CI: --pinentry-mode loopback --passphrase-file F).
set -eu
KEY=$1
shift
for CHANGES in "$@"; do
	DIR=$(dirname "$CHANGES")
	DSC=$DIR/$(sed -n 's/^ [0-9a-f]\{32\} [0-9]* [^ ]* [^ ]* \(.*\.dsc\)$/\1/p' "$CHANGES")
	[ -f "$DSC" ] || { echo "no .dsc listed in $CHANGES" >&2; exit 1; }
	for f in "$DSC" "$CHANGES"; do
		if head -n 1 "$f" | grep -q '^-----BEGIN PGP SIGNED MESSAGE'; then
			echo "$f is already signed" >&2
			exit 1
		fi
	done
	# shellcheck disable=SC2086 # GPG_OPTS is several options
	gpg --batch --yes ${GPG_OPTS:-} -u "$KEY" --digest-algo SHA512 --clearsign -o "$DSC.asc" "$DSC"
	mv "$DSC.asc" "$DSC"
	# The .changes lists the .dsc's size and hashes; the signature changed both.
	python3 -I - "$CHANGES" "$DSC" <<'EOF'
import hashlib, os, sys
changes, dsc = sys.argv[1], sys.argv[2]
data = open(dsc, "rb").read()
name, size = os.path.basename(dsc), str(len(data))
sums = {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest()}
out, section = [], None
for line in open(changes).read().split("\n"):
    if line and not line[0].isspace():
        section = line.split(":")[0]
    parts = line.split()
    if line.startswith(" ") and parts and parts[-1] == name:
        algo = {"Files": "md5", "Checksums-Sha1": "sha1", "Checksums-Sha256": "sha256"}[section]
        parts[0], parts[1] = sums[algo], size
        line = " " + " ".join(parts)
    out.append(line)
open(changes, "w").write("\n".join(out))
EOF
	# shellcheck disable=SC2086 # GPG_OPTS is several options
	gpg --batch --yes ${GPG_OPTS:-} -u "$KEY" --digest-algo SHA512 --clearsign -o "$CHANGES.asc" "$CHANGES"
	mv "$CHANGES.asc" "$CHANGES"
	gpg --verify "$DSC" 2>&1 | grep -E 'Good signature|BAD' || true
	gpg --verify "$CHANGES" 2>&1 | grep -E 'Good signature|BAD' || true
done
