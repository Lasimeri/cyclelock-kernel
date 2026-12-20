#!/usr/bin/env bash
# Apply CycleLock cleanly to an extracted Linux 7.3.10 kernel tree
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 /path/to/linux-7.3.10" >&2
  exit 2
fi

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
KDIR="$1"

cp -a "${REPO_DIR}/include/linux/cyclelock.h" "${KDIR}/include/linux/cyclelock.h"
cp -a "${REPO_DIR}/include/uapi/linux/cyclelock.h" "${KDIR}/include/uapi/linux/cyclelock.h"
rm -rf "${KDIR}/security/cyclelock"
cp -a "${REPO_DIR}/security/cyclelock" "${KDIR}/security/cyclelock"
patch -d "${KDIR}" -Np1 < "${REPO_DIR}/patches/cyclelock-linux-7.3.10.patch"

echo "CycleLock cleanly applied to ${KDIR}."
echo "Enable CONFIG_SECURITY_CYCLELOCK=y and merge cachyos/config.cyclelock before building."
