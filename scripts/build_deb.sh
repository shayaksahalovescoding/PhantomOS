#!/usr/bin/env bash
# Build the installable Debian package: dist/debs/phantom-os_0.1.0_all.deb
# Run inside WSL2/Linux Kali build host.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="0.1.0"
PKG="phantom-os"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

DIST_PY="$STAGE/usr/lib/python3/dist-packages"
BIN_DIR="$STAGE/usr/bin"
SYS_DIR="$STAGE/lib/systemd/system"
APP_DIR="$STAGE/usr/share/applications"
DOC_DIR="$STAGE/usr/share/doc/phantom-os"
AA_DIR="$STAGE/etc/apparmor.d"
ETC_DIR="$STAGE/etc/phantom"

mkdir -p "$STAGE/DEBIAN" "$DIST_PY" "$BIN_DIR" "$SYS_DIR" "$APP_DIR" "$DOC_DIR" "$AA_DIR" "$ETC_DIR"

# 1. Copy Python packages (excluding __pycache__)
cp -a "$REPO/src/phantom" "$DIST_PY/"
if [ -d "$REPO/desktop/phantom_desktop" ]; then
  cp -a "$REPO/desktop/phantom_desktop" "$DIST_PY/"
fi
find "$DIST_PY" -name '__pycache__' -o -name '*.pyc' | xargs -r rm -rf

# 2. Create clean executable entrypoints in /usr/bin
make_entry() {
  local name="$1" mod="$2" fn="$3"
  cat > "$BIN_DIR/$name" <<EOF
#!/usr/bin/python3
import sys
from ${mod} import ${fn}
if __name__ == "__main__":
    raise SystemExit(${fn}())
EOF
  chmod 0755 "$BIN_DIR/$name"
}

make_entry "phantom-api"       "phantom.api.main"          "main"
make_entry "phantom-executor"  "phantom.executor.main"     "main"
make_entry "phantom-scope"     "phantom.policy.cli"        "main"
if [ -d "$REPO/desktop/phantom_desktop" ]; then
  make_entry "phantom-desktop"   "phantom_desktop.main"      "main"
  make_entry "phantom-firstboot" "phantom_desktop.firstboot" "main"
  make_entry "phantom-estop"     "phantom_desktop.estop_cli" "main"
fi

# 3. Copy systemd units, AppArmor profile, desktop launchers, docs, and default config
for u in "$REPO"/packaging/systemd/*.service; do
  [ -f "$u" ] && cp "$u" "$SYS_DIR/"
done
for a in "$REPO"/packaging/apparmor/*; do
  [ -f "$a" ] && cp "$a" "$AA_DIR/"
done
if [ -d "$REPO/packaging/desktop" ]; then
  for d in "$REPO"/packaging/desktop/*.desktop; do
    [ -f "$d" ] && cp "$d" "$APP_DIR/"
  done
  if [ -f "$REPO/packaging/desktop/phantom-firstboot-autostart.desktop" ]; then
    mkdir -p "$STAGE/etc/xdg/autostart"
    cp "$REPO/packaging/desktop/phantom-firstboot-autostart.desktop" "$STAGE/etc/xdg/autostart/"
    rm -f "$APP_DIR/phantom-firstboot-autostart.desktop"
  fi
fi
cp "$REPO/os/phantom-config/common/includes.chroot/etc/phantom/phantom.yaml" "$ETC_DIR/phantom.yaml"
for md in "$REPO"/docs/*.md "$REPO/PROJECT_MASTER_PLAN.md"; do
  [ -f "$md" ] && cp "$md" "$DOC_DIR/"
done

# Normalize POSIX permissions (source tree may live on NTFS /mnt/d with 0777 bits)
chmod 0755 "$STAGE" "$STAGE/etc" "$STAGE/etc/apparmor.d" "$STAGE/etc/phantom" "$STAGE/etc/xdg" \
           "$STAGE/lib" "$STAGE/lib/systemd" "$STAGE/lib/systemd/system" \
           "$STAGE/usr" "$STAGE/usr/bin" "$STAGE/usr/lib" "$STAGE/usr/lib/python3" \
           "$STAGE/usr/lib/python3/dist-packages" "$STAGE/usr/share" "$STAGE/usr/share/applications" "$STAGE/usr/share/doc"
find "$DIST_PY" "$DOC_DIR" "$SYS_DIR" "$APP_DIR" "$AA_DIR" "$ETC_DIR" -type d -exec chmod 0755 {} +
find "$DIST_PY" "$DOC_DIR" "$SYS_DIR" "$APP_DIR" "$AA_DIR" "$ETC_DIR" -type f -exec chmod 0644 {} +
[ -d "$STAGE/etc/xdg/autostart" ] && chmod 0755 "$STAGE/etc/xdg/autostart" && chmod 0644 "$STAGE/etc/xdg/autostart"/*
chmod 0755 "$BIN_DIR"/*

# Strip any CRLF across staged files
find "$STAGE" -type f -exec sed -i 's/\r$//' {} + 2>/dev/null || true

# 4. DEBIAN control & maintainer scripts
cat > "$STAGE/DEBIAN/conffiles" <<'EOF'
/etc/phantom/phantom.yaml
EOF

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG}
Version: ${VER}
Section: security
Priority: optional
Architecture: all
Maintainer: PHANTOM OS Engineering <engineering@phantom-os.local>
Depends: python3 (>= 3.11), python3-fastapi, python3-uvicorn, python3-httpx, python3-pydantic, python3-psutil, python3-yaml, sqlite3, bubblewrap
Recommends: python3-pyside6.qtwidgets, python3-pyside6.qtcharts, python3-numpy, python3-seccomp, nftables, qemu-system-x86, qemu-utils, apparmor, espeak-ng
Description: PHANTOM OS AI-Native Cybersecurity Runtime and Workstation Suite
 Provides the central multi-agent orchestrator, VRAM-aware local Ollama model
 router, deterministic scope & policy engine, bubblewrap-isolated execution
 broker, hybrid FTS5/vector memory, offline cyber intelligence center, lab
 manager, security monitor, voice controller, and PySide6 workstation desktop.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
    if ! getent group phantom >/dev/null 2>&1; then
        groupadd -r phantom
    fi
    if ! id -u phantom >/dev/null 2>&1; then
        useradd -r -g phantom -s /usr/sbin/nologin -d /var/lib/phantom phantom
    fi
    mkdir -p /var/lib/phantom /var/lib/phantom/scopes /var/lib/phantom/evidence /var/lib/phantom/reports /var/lib/phantom/work /var/lib/phantom/backups /run/phantom
    chown phantom:phantom /var/lib/phantom /var/lib/phantom/evidence /var/lib/phantom/reports /var/lib/phantom/work /var/lib/phantom/backups
    chmod 0750 /var/lib/phantom /run/phantom
    chown root:phantom /var/lib/phantom/scopes /run/phantom
    chmod 0750 /var/lib/phantom/scopes

    # Provision read-only default loopback/lab scope owned by root:phantom (0640) — AI process cannot modify it
    if [ ! -f /var/lib/phantom/scopes/local-lab.yaml ]; then
        cat > /var/lib/phantom/scopes/local-lab.yaml <<'YAML'
name: local-lab
authorized_by: system-bootstrap
assets:
  - 127.0.0.1
  - localhost
ip_ranges:
  - 127.0.0.0/8
  - 10.240.0.0/16
hostnames:
  - localhost
  - "*.lab.local"
excluded: []
permitted_categories:
  - recon
  - network
  - web
  - exploit-lab
  - reverse
  - forensics
  - osint
  - malware
  - wireless
  - research
max_risk: active_safe
network_boundaries:
  - lo
max_concurrency: 2
max_runtime_seconds: 600
require_approval_for: []
lab_only: true
YAML
        chown root:phantom /var/lib/phantom/scopes/local-lab.yaml
        chmod 0640 /var/lib/phantom/scopes/local-lab.yaml
    fi

    # Pre-create shared local API token readable by phantom service and members of group phantom
    if [ ! -f /var/lib/phantom/api.token ]; then
        python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > /var/lib/phantom/api.token
        chown phantom:phantom /var/lib/phantom/api.token
        chmod 0640 /var/lib/phantom/api.token
    fi

    # Generate initial executor binary allowlist if registry module is ready
    python3 - <<'PY' 2>/dev/null || true
import json, pathlib
from phantom.core.config import load_config
from phantom.core.services import build_core_services
from phantom.registry.registry import build_tool_registry
from phantom.registry.allowlist import generate_allowlist
cfg = load_config("/etc/phantom/phantom.yaml")
svc = build_core_services(cfg)
reg = build_tool_registry(svc, auto_refresh=True)
allow = generate_allowlist(reg)
p = pathlib.Path("/etc/phantom/executor-allowlist.json")
p.write_text(json.dumps(allow, indent=2), encoding="utf-8")
PY
    if [ -f /etc/phantom/executor-allowlist.json ]; then
        chown root:phantom /etc/phantom/executor-allowlist.json
        chmod 0640 /etc/phantom/executor-allowlist.json
    fi

    # Re-apply runtime ownership AFTER build_core_services() ran as root above, so phantom-api
    # (User=phantom) can open/migrate phantom.db, -wal, and -shm cleanly on first boot.
    chown -R phantom:phantom /var/lib/phantom
    chmod 0750 /var/lib/phantom /run/phantom
    if [ -f /var/lib/phantom/api.token ]; then
        chown phantom:phantom /var/lib/phantom/api.token
        chmod 0640 /var/lib/phantom/api.token
    fi
    chown -R root:phantom /var/lib/phantom/scopes /run/phantom
    chmod 0750 /var/lib/phantom/scopes
    if [ -f /var/lib/phantom/scopes/local-lab.yaml ]; then
        chmod 0640 /var/lib/phantom/scopes/local-lab.yaml
    fi

    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable phantom-executor.service phantom-api.service phantom-bootstrap-ai.service 2>/dev/null || true
        if [ -d /run/systemd/system ]; then
            systemctl daemon-reload || true
            systemctl restart phantom-executor.service phantom-api.service || true
        fi
    fi
fi
exit 0
EOF

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop phantom-api.service phantom-executor.service 2>/dev/null || true
fi
exit 0
EOF

chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm"

mkdir -p "$REPO/dist/debs"
OUT_DEB="$REPO/dist/debs/${PKG}_${VER}_all.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
dpkg-deb --info "$OUT_DEB"
echo "Built Debian package: $OUT_DEB"
