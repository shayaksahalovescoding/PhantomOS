#!/usr/bin/env bash
# PHANTOM OS build-host probe. Read-only. Run inside the Kali build environment.
for t in lb live-build debootstrap xorriso mksquashfs qemu-system-x86_64 qemu-img git python3 pip3 sqlite3 isohybrid mtools grub-mkrescue ovmf sudo dpkg-buildpackage dh fakeroot; do
  printf '%-24s' "$t"; command -v "$t" || echo MISSING
done
echo "--- versions"
python3 --version; git --version; lb --version 2>&1 | head -1
echo "--- python3 path"; command -v python3; ls /usr/bin/python3* 2>/dev/null
echo "--- cpu virt flags"; grep -o -m1 -E 'vmx|svm' /proc/cpuinfo || echo "no vmx/svm exposed"
echo "--- kvm"; ls -l /dev/kvm 2>&1
echo "--- systemd pid1"; ps -p 1 -o comm=
echo "--- fs"; df -h / /tmp | cat
echo "--- sqlite fts5"; python3 - <<'PY'
import sqlite3
c = sqlite3.connect(":memory:")
try:
    c.execute("create virtual table t using fts5(a)"); print("fts5: OK", sqlite3.sqlite_version)
except Exception as e:
    print("fts5: NO", e)
PY
echo "--- dpkg arch"; dpkg --print-architecture
echo "--- net"; (getent hosts http.kali.org && echo "dns ok") || echo "dns FAIL"
curl -sI --max-time 8 https://http.kali.org/kali/dists/kali-rolling/InRelease | head -1 || echo "http FAIL"
