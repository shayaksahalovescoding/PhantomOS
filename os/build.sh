#!/usr/bin/env bash
# PHANTOM OS image build driver. Runs INSIDE the Kali build host (WSL2 kali-linux or a Kali VM), as root.
#
#   sudo os/build.sh --profile live       --config-only   # validate Live ISO configuration
#   sudo os/build.sh --profile installer  --config-only   # validate Installer ISO configuration
#   sudo os/build.sh --profile live                       # build PHANTOM OS Live ISO
#   sudo os/build.sh --profile installer                  # build PHANTOM OS Installer ISO
#
# Reproducibility: Kali's live-build-config is pinned to the commit in os/live-build-config.lock;
# PHANTOM files are overlaid on top of it; live-build package cache ($CACHE/lb-cache) and
# apt-cacher-ng (127.0.0.1:3142 if running) are reused across builds.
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
    -h|--help) sed -n '2,12p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$PROFILE" in live|installer) ;; *) echo "profile must be live|installer" >&2; exit 2 ;; esac
[ "$(id -u)" -eq 0 ] || { echo "must run as root (live-build requirement)" >&2; exit 1; }

WORK="$CACHE/phantom-iso/$PROFILE"
SHARED_CACHE="$CACHE/lb-cache"
SRC="$CACHE/live-build-config"
OUTDIR="${OUTDIR:-$REPO/release}"

# Auto-use local apt-cacher-ng if listening on 127.0.0.1:3142
if ( : </dev/tcp/127.0.0.1/3142 ) 2>/dev/null; then
  export http_proxy="http://127.0.0.1:3142"
  echo "[proxy] using local apt-cacher-ng at $http_proxy"
fi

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

echo "[3/6] prepare work tree $WORK (preserving package cache)"
mkdir -p "$SHARED_CACHE"
if [ -d "$WORK/cache" ] && [ ! -L "$WORK/cache" ]; then
  cp -a "$WORK/cache/." "$SHARED_CACHE/" 2>/dev/null || true
fi
# Unmount any leftover chroot bind mounts safely before cleaning WORK
for mp in dev/pts dev proc sys run; do
  if mountpoint -q "$WORK/chroot/$mp" 2>/dev/null; then umount -lf "$WORK/chroot/$mp" || true; fi
done
rm -rf "$WORK"; mkdir -p "$WORK"
cp -a "$SRC/." "$WORK/"
ln -s "$SHARED_CACHE" "$WORK/cache"

cp -a "$REPO/os/phantom-config/common/." "$WORK/kali-config/common/"
mkdir -p "$WORK/kali-config/variant-$VARIANT"
cp -a "$REPO/os/phantom-config/variant-$VARIANT/." "$WORK/kali-config/variant-$VARIANT/"

# Merge optional modular package groups if PHANTOM_PACKAGE_GROUPS is set (comma-separated)
if [ -n "${PHANTOM_PACKAGE_GROUPS:-}" ]; then
  IFS=',' read -ra GRPS <<< "$PHANTOM_PACKAGE_GROUPS"
  for g in "${GRPS[@]}"; do
    gf="$REPO/os/package-groups/${g}.list.chroot"
    [ -f "$gf" ] && cp "$gf" "$WORK/kali-config/common/package-lists/group-${g}.list.chroot"
  done
fi

cat "$REPO/os/preseed.phantom.cfg" >> "$WORK/kali-config/common/includes.installer/preseed.cfg"
if [ "$PROFILE" = "installer" ] && [ -f "$REPO/os/preseed.installer-auto.cfg" ]; then
  mkdir -p "$WORK/kali-config/common/includes.binary/install"
  cp "$REPO/os/preseed.installer-auto.cfg" "$WORK/kali-config/common/includes.binary/install/preseed-auto.cfg"
fi

# Ensure strict LF line endings on all overlaid hooks/scripts/configs
find "$WORK/kali-config/common" "$WORK/kali-config/variant-$VARIANT" -type f \
  \( -name '*.chroot' -o -name '*.binary' -o -name '*.plymouth' -o -name '*.script' -o -name '*.cfg' -o -name '*.conf' -o -name '*.theme' -o -name '*.desktop' -o -name 'phantom-*' \) \
  -exec sed -i 's/\r$//' {} + 2>/dev/null || true

chmod +x "$WORK"/kali-config/common/hooks/live/*.chroot \
         "$WORK"/kali-config/common/includes.chroot/usr/lib/phantom/phantom-session-init \
         "$WORK"/kali-config/common/includes.chroot/usr/lib/live/config/* \
         "$WORK"/kali-config/common/includes.installer/usr/lib/finish-install.d/* \
         "$WORK"/kali-config/common/includes.chroot/usr/bin/phantom-* 2>/dev/null || true

# Include locally built PHANTOM .deb packages (installed into both Live squashfs and target installed OS)
if compgen -G "$REPO/dist/debs/*.deb" >/dev/null; then
  mkdir -p "$WORK/kali-config/common/packages.chroot"
  cp -v "$REPO"/dist/debs/*.deb "$WORK/kali-config/common/packages.chroot/"
fi

echo "[4/6] apply image identity & profile ($PROFILE) configuration"
VOL_LABEL="PHANTOM_$(echo "$PROFILE" | tr '[:lower:]' '[:upper:]')"
sed -i \
  -e 's|--iso-application "Kali Linux"|--iso-application "PHANTOM OS"|' \
  -e 's|--iso-publisher "Kali"|--iso-publisher "PHANTOM OS Project"|' \
  -e "s|--iso-volume \"Kali Live\"|--iso-volume \"${VOL_LABEL}\"|" \
  "$WORK/auto/config"

# Differentiate Live ISO vs Installer ISO boot menus:
# - Live ISO: boots Live workstation by default; includes forensic & USB persistence modes.
# - Installer ISO: defaults to Graphical/Text Installer + Automated Virtual Disk Install entry for unattended/VM provisioning.
sed -i \
  -e 's/Live system (@FLAVOUR_LIVE@ forensic mode)/PHANTOM OS Live (forensic mode, no automount)/' \
  -e 's/(check kali.org\/prst)/(persistent partition)/' \
  "$WORK/kali-config/common/bootloaders/grub-pc/grub.cfg"

if [ "$PROFILE" = "installer" ]; then
  cat >> "$WORK/kali-config/common/bootloaders/grub-pc/config.cfg" <<'EOF'
set default="Install"
set timeout=5
EOF
  # Add unattended preseed boot entry for automated disk installation verification
  cat >> "$WORK/kali-config/common/bootloaders/grub-pc/grub.cfg" <<'EOF'
menuentry "PHANTOM OS Automated Install (preseed)" --id auto-install {
    linux /install/vmlinuz auto=true priority=critical file=/cdrom/install/preseed-auto.cfg quiet net.ifnames=0 console=tty0 console=ttyS0,115200n8 ---
    initrd /install/initrd.gz
}
EOF
  if [ -f "$WORK/kali-config/common/bootloaders/syslinux_common/menu.cfg" ]; then
    cat >> "$WORK/kali-config/common/bootloaders/syslinux_common/menu.cfg" <<'EOF'

label autoinstall
	menu label ^Automated Install (PHANTOM OS Disk Provision)
	kernel /install/vmlinuz
	append vga=788 initrd=/install/initrd.gz auto=true priority=critical file=/cdrom/install/preseed-auto.cfg quiet net.ifnames=0 console=tty0 console=ttyS0,115200n8 ---
EOF
  fi
fi

grep -q 'iso-application "PHANTOM OS"' "$WORK/auto/config" || { echo "identity patch did not apply" >&2; exit 1; }

echo "[5/6] lb config (variant=$VARIANT profile=$PROFILE)"
cd "$WORK"
ln -sf sid /usr/share/live/build/data/debian-cd/kali-rolling 2>/dev/null || true

EXTRA_LB=()
if [ "$PROFILE" = "live" ]; then
  # Live image focuses on Live USB / RAM / Persistence boot (no d-i payload needed on Live-only image)
  sed -i 's/lb_opts+=(--debian-installer live)/lb_opts+=(--debian-installer none)/' "$WORK/auto/config"
fi

lb config -a amd64 --distribution kali-rolling \
  --parent-mirror-bootstrap http://kali.download/kali \
  --mirror-bootstrap http://kali.download/kali \
  --parent-mirror-chroot http://kali.download/kali \
  --mirror-chroot http://kali.download/kali \
  --parent-mirror-binary http://kali.download/kali \
  --mirror-binary http://kali.download/kali \
  --parent-mirror-debian-installer http://kali.download/kali \
  --mirror-debian-installer http://kali.download/kali \
  --apt-options "--yes -o Acquire::Retries=5 -o Acquire::ForceIPv4=true" \
  --loadlin false \
  "${EXTRA_LB[@]}" \
  -- --variant "$VARIANT"

test -f config/binary && grep -q 'PHANTOM OS' config/binary && echo "config OK: ISO identity = PHANTOM OS ($VOL_LABEL)"
find config/package-lists -type f | sort

if [ "$CONFIG_ONLY" -eq 1 ]; then echo "[6/6] --config-only: stopping before build"; exit 0; fi

echo "[6/6] lb build (log: $WORK/build.log)"
if [ ! -e /usr/share/keyrings/kali-archive-keyring.pgp ] && [ -f /usr/share/keyrings/kali-archive-keyring.gpg ]; then
  ln -sf /usr/share/keyrings/kali-archive-keyring.gpg /usr/share/keyrings/kali-archive-keyring.pgp
fi
mkdir -p "$OUTDIR"
lb build 2>&1 | tee "$WORK/build.log"
ISO_SRC="$(ls -1 "$WORK"/*.iso 2>/dev/null | head -1)"
[ -n "$ISO_SRC" ] || { echo "ERROR: lb build produced no .iso file" >&2; exit 1; }
DEST_ISO="$OUTDIR/phantom-os-0.1-${PROFILE}-amd64.iso"
cp -fv "$ISO_SRC" "$DEST_ISO"
sha256sum "$DEST_ISO" | tee "$DEST_ISO.sha256"
echo "BUILT: $DEST_ISO"
