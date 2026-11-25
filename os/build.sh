#!/usr/bin/env bash
# PHANTOM OS image build driver. Runs INSIDE the Kali build host (WSL2 kali-linux or a Kali VM), as root.
#
#   sudo os/build.sh --profile live       --config-only   # validate configuration only (fast)
#   sudo os/build.sh --profile live                       # full Live ISO build (long, multi-GB download)
#
# Reproducibility: Kali's live-build-config is pinned to the commit in os/live-build-config.lock;
# PHANTOM files are overlaid on top of it; the work tree is rebuilt from scratch each run.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK="$(tr -d '[:space:]' < "$REPO/os/live-build-config.lock")"
UPSTREAM="https://gitlab.com/kalilinux/build-scripts/live-build-config.git"
CACHE="${PHANTOM_CACHE:-/home/build}"
PROFILE="live"; CONFIG_ONLY=0; VARIANT="phantom"; OUTDIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --variant) VARIANT="$2"; shift 2 ;;
    --output)  OUTDIR="$2"; shift 2 ;;
    --config-only) CONFIG_ONLY=1; shift ;;
    -h|--help) sed -n '2,9p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$PROFILE" in live|installer) ;; *) echo "profile must be live|installer" >&2; exit 2 ;; esac
[ "$(id -u)" -eq 0 ] || { echo "must run as root (live-build requirement)" >&2; exit 1; }

WORK="$CACHE/phantom-iso/$PROFILE"
SRC="$CACHE/live-build-config"
OUTDIR="${OUTDIR:-$WORK/output}"

echo "[1/6] validate source configuration"
for f in os/phantom-config/variant-phantom/package-lists/kali.list.chroot \
         os/phantom-config/common/package-lists/phantom.list.chroot \
         os/phantom-config/common/hooks/live/0100-phantom-identity.chroot \
         os/preseed.phantom.cfg; do
  [ -s "$REPO/$f" ] || { echo "missing/empty: $f" >&2; exit 1; }
done
sh -n "$REPO/os/phantom-config/common/hooks/live/0100-phantom-identity.chroot"
sh -n "$REPO/os/phantom-config/common/includes.chroot/usr/lib/phantom/phantom-session-init"

echo "[2/6] fetch pinned live-build-config @ $LOCK"
[ -d "$SRC/.git" ] || git clone "$UPSTREAM" "$SRC"
git -C "$SRC" fetch --quiet origin || echo "warning: fetch failed, using cached objects"
git -C "$SRC" reset --hard --quiet "$LOCK"
git -C "$SRC" clean -fdxq

echo "[3/6] prepare work tree $WORK"
rm -rf "$WORK"; mkdir -p "$WORK"
cp -a "$SRC/." "$WORK/"
cp -a "$REPO/os/phantom-config/common/." "$WORK/kali-config/common/"
mkdir -p "$WORK/kali-config/variant-$VARIANT"
cp -a "$REPO/os/phantom-config/variant-$VARIANT/." "$WORK/kali-config/variant-$VARIANT/"
cat "$REPO/os/preseed.phantom.cfg" >> "$WORK/kali-config/common/includes.installer/preseed.cfg"
chmod +x "$WORK"/kali-config/common/hooks/live/*.chroot \
         "$WORK"/kali-config/common/includes.chroot/usr/lib/phantom/phantom-session-init
# Locally built PHANTOM .deb packages (Phase 12) are picked up from config/packages.chroot
if compgen -G "$REPO/dist/debs/*.deb" >/dev/null; then
  mkdir -p "$WORK/kali-config/common/packages.chroot"
  cp "$REPO"/dist/debs/*.deb "$WORK/kali-config/common/packages.chroot/"
fi

echo "[4/6] apply image identity patch to auto/config (Kali strings -> PHANTOM)"
sed -i \
  -e 's|--iso-application "Kali Linux"|--iso-application "PHANTOM OS"|' \
  -e 's|--iso-publisher "Kali"|--iso-publisher "PHANTOM OS Project"|' \
  -e "s|--iso-volume \"Kali Live\"|--iso-volume \"PHANTOM_${PROFILE}\"|" \
  "$WORK/auto/config"
grep -q 'iso-application "PHANTOM OS"' "$WORK/auto/config" || { echo "identity patch did not apply" >&2; exit 1; }
# Kali's grub menu text -> PHANTOM
sed -i -e 's/Live system (@FLAVOUR_LIVE@ forensic mode)/PHANTOM OS Live (forensic mode, no automount)/' \
       -e 's/(check kali.org\/prst)/(persistent partition)/' \
  "$WORK/kali-config/common/bootloaders/grub-pc/grub.cfg"

echo "[5/6] lb config (variant=$VARIANT profile=$PROFILE)"
cd "$WORK"
ln -sf sid /usr/share/live/build/data/debian-cd/kali-rolling 2>/dev/null || true
lb config -a amd64 --distribution kali-rolling \
  --parent-mirror-bootstrap http://http.kali.org/kali \
  --mirror-bootstrap http://http.kali.org/kali \
  --mirror-chroot http://http.kali.org/kali \
  --mirror-debian-installer http://http.kali.org/kali \
  -- --variant "$VARIANT"
test -f config/binary && grep -q 'PHANTOM OS' config/binary && echo "config OK: ISO identity = PHANTOM OS"
find config/package-lists -type f | sort

if [ "$CONFIG_ONLY" -eq 1 ]; then echo "[6/6] --config-only: stopping before build"; exit 0; fi

echo "[6/6] lb build (log: $WORK/build.log)"
mkdir -p "$OUTDIR"
lb build 2>&1 | tee "$WORK/build.log"
ls -l "$WORK"/*.iso 2>/dev/null && mv -v "$WORK"/*.iso "$OUTDIR"/
