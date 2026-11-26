#!/usr/bin/env bash
# One-time Kali build-host setup (idempotent). Run as root inside the WSL2/VM build host.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# KVM at boot (WSL2 needs the module loaded explicitly; requires nestedVirtualization=true in .wslconfig)
if grep -q '^\[boot\]' /etc/wsl.conf 2>/dev/null; then
  grep -q 'kvm_intel' /etc/wsl.conf || sed -i '/^\[boot\]/a command = "modprobe kvm_intel; chmod 666 /dev/kvm"' /etc/wsl.conf
else
  printf '\n[boot]\ncommand = "modprobe kvm_intel; chmod 666 /dev/kvm"\n' >> /etc/wsl.conf
fi
modprobe kvm_intel 2>/dev/null || true
[ -e /dev/kvm ] && chmod 666 /dev/kvm
if [ ! -e /usr/share/keyrings/kali-archive-keyring.pgp ] && [ -f /usr/share/keyrings/kali-archive-keyring.gpg ]; then
  ln -sf /usr/share/keyrings/kali-archive-keyring.gpg /usr/share/keyrings/kali-archive-keyring.pgp
fi

apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  qemu-utils qemu-system-x86 ovmf sqlite3 debhelper dh-python devscripts \
  python3-venv python3-pip python3-pytest python3-pytest-asyncio python3-fastapi \
  python3-uvicorn python3-httpx python3-pydantic python3-psutil python3-yaml \
  python3-jsonschema python3-numpy python3-networkx python3-aiosqlite \
  python3-pyside6.qtwidgets python3-pyside6.qtcharts python3-seccomp bubblewrap nftables \
  apparmor-utils squashfs-tools genisoimage dosfstools sshpass openssh-client \
  apt-cacher-ng 2>&1 | tail -3
echo "kvm: $(ls -l /dev/kvm 2>&1)"
