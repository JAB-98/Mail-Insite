#!/usr/bin/env bash
# Build, sign and (optionally) publish a Mail Insite release.
#   scripts/sign-release.sh vX.Y.Z [--publish] [--key ~/.ssh/mail-insite-release]
# Run it on the computer that holds the private signing key (see deploy/keys/README.md).
set -euo pipefail

TAG=${1:?usage: scripts/sign-release.sh vX.Y.Z [--publish] [--key FILE]}
shift
PUBLISH=0
KEY=${MAIL_INSITE_SIGNING_KEY:-$HOME/.ssh/mail-insite-release}
while [ $# -gt 0 ]; do
  case "$1" in
    --publish) PUBLISH=1 ;;
    --key) KEY=$2; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

cd "$(git rev-parse --show-toplevel)"
VER=${TAG#v}
[ "$(cat VERSION)" = "$VER" ] || { echo "VERSION says $(cat VERSION), not $VER." >&2; exit 1; }
[ -s deploy/keys/allowed_signers ] || { echo "deploy/keys/allowed_signers is missing." >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "Commit your changes first." >&2; exit 1; }

COMMIT=$(git rev-parse HEAD)
NAME="mail-insite-$VER"
OUT=dist/$TAG
rm -rf "$OUT" && mkdir -p "$OUT"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git archive --format=tar --prefix="$NAME/" HEAD > "$tmp/src.tar"
mkdir -p "$tmp/$NAME" && echo "$COMMIT" > "$tmp/$NAME/COMMIT"
tar -rf "$tmp/src.tar" -C "$tmp" "$NAME/COMMIT"
gzip -n -9 < "$tmp/src.tar" > "$OUT/$NAME.tar.gz"

(cd "$OUT" && sha256sum "$NAME.tar.gz" > SHA256SUMS)
ssh-keygen -Y sign -f "$KEY" -n mail-insite-release "$OUT/SHA256SUMS"
ssh-keygen -Y verify -f deploy/keys/allowed_signers -I releases@mail-insite -n mail-insite-release \
  -s "$OUT/SHA256SUMS.sig" < "$OUT/SHA256SUMS"
echo "Signed release files are in $OUT"

if [ "$PUBLISH" -eq 1 ]; then
  existing=$(git rev-parse -q --verify "refs/tags/$TAG^{commit}" || true)
  if [ -z "$existing" ]; then
    git tag -a "$TAG" -m "Mail Insite $VER" "$COMMIT"
  elif [ "$existing" != "$COMMIT" ]; then
    echo "Tag $TAG already exists on another commit (${existing:0:7}). Bump VERSION, or delete it: git tag -d $TAG && git push origin :refs/tags/$TAG" >&2
    exit 1
  fi
  git push origin "$TAG"
  gh release create "$TAG" --title "Mail Insite $VER" --notes "See CHANGELOG.md" \
    "$OUT/$NAME.tar.gz" "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.sig"
fi
