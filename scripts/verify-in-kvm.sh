#!/usr/bin/env bash
# Live-boot linux-7.3.10-cyclelock inside a real QEMU/KVM virtual machine
# (zero host reboot) and run the complete 14-test adversarial verification suite.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BZIMAGE="${1:-${REPO_DIR}/linux-7.3.10/arch/x86/boot/bzImage}"
INITRD="${REPO_DIR}/initramfs-kvm.cpio.gz"
LOG_OPTIN="${REPO_DIR}/build/kvm-verify-optin.log"
LOG_ALL="${REPO_DIR}/build/kvm-verify-all.log"

mkdir -p "${REPO_DIR}/build"

if [ ! -f "${BZIMAGE}" ]; then
  echo "ERROR: bzImage not found at ${BZIMAGE}" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

mkdir -p "${STAGE}"/{bin,sbin,lib,lib64,usr/lib,proc,sys,dev,tmp}

cp -a "${REPO_DIR}/userspace/cyclelock-verify" "${STAGE}/init"
cp -a "${REPO_DIR}/userspace/cyclelockctl" "${STAGE}/bin/cyclelockctl"
cp -a "${REPO_DIR}/userspace/cyclelock-exec" "${STAGE}/bin/cyclelock-exec"
cp -a "${REPO_DIR}/userspace/standalone_worker" "${STAGE}/bin/standalone_worker"
chmod 755 "${STAGE}/init" "${STAGE}"/bin/*

for bin in "${STAGE}/init" "${STAGE}/bin/cyclelockctl" "${STAGE}/bin/cyclelock-exec" "${STAGE}/bin/standalone_worker"; do
  ldd "$bin" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i }' | while read -r lib; do
    if [ -e "$lib" ]; then
      real="$(readlink -f "$lib")"
      mkdir -p "${STAGE}$(dirname "$lib")" "${STAGE}$(dirname "$real")"
      cp -nL "$lib" "${STAGE}${lib}" 2>/dev/null || true
      cp -n "$real" "${STAGE}${real}" 2>/dev/null || true
    fi
  done
done

( cd "${STAGE}" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "${INITRD}" )
echo "=== Built KVM initramfs: $(ls -lh "${INITRD}") ==="

rm -f "${LOG_OPTIN}" "${LOG_ALL}"

echo "=== KVM RUN 1: cyclelock.mode=optin (Full 14-Test Adversarial Suite) ==="
timeout 45 qemu-system-x86_64 \
  -enable-kvm \
  -cpu host \
  -smp 4 \
  -m 1024M \
  -kernel "${BZIMAGE}" \
  -initrd "${INITRD}" \
  -append "console=ttyS0,115200 panic=-1 quiet cyclelock.mode=optin cyclelock.reseed_ms=1000" \
  -display none \
  -no-reboot \
  -serial "file:${LOG_OPTIN}" \
  -monitor none </dev/null
cat "${LOG_OPTIN}"

echo ""
echo "=== KVM RUN 2: cyclelock.mode=all cyclelock.lockdown=1 (Global Auto-Blackbox + Lockdown) ==="
timeout 45 qemu-system-x86_64 \
  -enable-kvm \
  -cpu host \
  -smp 4 \
  -m 1024M \
  -kernel "${BZIMAGE}" \
  -initrd "${INITRD}" \
  -append "console=ttyS0,115200 panic=-1 quiet cyclelock.mode=all cyclelock.lockdown=1 cyclelock.window_pages=32 cyclelock.reseed_ms=1000" \
  -display none \
  -no-reboot \
  -serial "file:${LOG_ALL}" \
  -monitor none </dev/null
cat "${LOG_ALL}"

echo ""
echo "=== ADVERSARIAL AUDIT SUMMARY ==="
grep -E 'CYCLELOCK_KVM_SUMMARY|\[FAIL\]|BUG:|Oops:|PANIC|Bad rss-counter|TAMPER DETECTED|STANDALONE_WORKER' "${LOG_OPTIN}" "${LOG_ALL}" || true
