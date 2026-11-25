#!/usr/bin/env bash
# Checks that each package name exists in the configured apt repos. Usage: pkgcheck.sh pkg...
for p in "$@"; do
  c=$(apt-cache policy "$p" 2>/dev/null | awk '/Candidate:/{print $2}')
  if [ -n "$c" ] && [ "$c" != "(none)" ]; then printf '%-36s %s\n' "$p" "$c"; else printf '%-36s NOT-IN-REPO\n' "$p"; fi
done
