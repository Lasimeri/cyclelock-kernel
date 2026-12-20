#!/usr/bin/env bash
# Launch an 8-core, 16 GiB memory-mapped QEMU/KVM instance of the currently
# running CachyOS system booted on linux-7.3.10-cyclelock with a visible GUI window.
# Maps /dev/nvme1n1 read-only through a file-backed QCOW2 copy-on-write overlay
# (plus QEMU -snapshot) so ZERO bytes are ever written to the host NVMe disk.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BZIMAGE="${REPO_DIR}/linux-7.3.10/arch/x86/boot/bzImage"
INITRD="${REPO_DIR}/initramfs-cachyos-vm.cpio.gz"
HOST_DISK="${HOST_DISK:-/dev/nvme1n1}"
OVERLAY_FILE="${OVERLAY_FILE:-/dev/shm/cyclelock-host-disk.qcow2}"
CL_MODE="${CL_MODE:-optin}"
CL_LOCKDOWN="${CL_LOCKDOWN:-0}"

for arg in "$@"; do
  case "$arg" in
    --all)      CL_MODE="all"; CL_LOCKDOWN="1" ;;
    --optin)    CL_MODE="optin"; CL_LOCKDOWN="0" ;;
    --disk=*)   HOST_DISK="${arg#--disk=}" ;;
    --overlay=*) OVERLAY_FILE="${arg#--overlay=}" ;;
  esac
done

if [ ! -f "${BZIMAGE}" ]; then
  echo "ERROR: ${BZIMAGE} not found" >&2
  exit 1
fi
if [ ! -f "${INITRD}" ]; then
  "${REPO_DIR}/scripts/build-vm-overlay-initrd.sh"
fi

# Detect available QEMU GUI display backend
DISP_LIST="$(qemu-system-x86_64 -display help 2>&1 || true)"
DISPLAY_OPT=""
if echo "${DISP_LIST}" | grep -qw gtk; then
  DISPLAY_OPT="gtk,gl=off,grab-on-hover=on"
elif echo "${DISP_LIST}" | grep -qw sdl; then
  DISPLAY_OPT="sdl,gl=off"
else
  echo "ERROR: No QEMU GUI display backend installed (qemu-system-x86_64 -display help reports only 'none')." >&2
  echo "Install the lightweight QEMU GUI + VirtIO-VGA modules (~120 KiB total):" >&2
  echo "  sudo pacman -S --needed qemu-ui-gtk qemu-ui-sdl qemu-hw-display-virtio-vga qemu-hw-display-virtio-gpu qemu-hw-display-virtio-gpu-pci" >&2
  exit 3
fi

if [ ! -r "${HOST_DISK}" ]; then
  echo "ERROR: Cannot read ${HOST_DISK} as $(id -un). Run with sudo -E so QEMU can read ${HOST_DISK} read-only while keeping your Wayland/X11 display:" >&2
  echo "  sudo -E $0 $*" >&2
  exit 4
fi

# Create fresh file-backed QCOW2 COW overlay pointing read-only at host NVMe disk
rm -f "${OVERLAY_FILE}"
qemu-img create -f qcow2 -F raw -b "${HOST_DISK}" "${OVERLAY_FILE}" >/dev/null
echo "=== CycleLock CachyOS VM Launch ==="
echo "  Kernel      : ${BZIMAGE} (linux-7.3.10-cyclelock)"
echo "  Initrd      : ${INITRD} (XFS ro,norecovery + 4 GiB RAM overlayfs)"
echo "  Disk Map    : ${OVERLAY_FILE} -> RO backing ${HOST_DISK} (snapshot=on, 0 host writes)"
echo "  Resources   : 8 vCPUs (-cpu host KVM) | 16 GiB RAM (memory-backend-memfd)"
echo "  Display     : ${DISPLAY_OPT} (virtio-vga, no GPU passthrough required)"
echo "  CycleLock   : mode=${CL_MODE} lockdown=${CL_LOCKDOWN}"

exec qemu-system-x86_64 \
  -name "CachyOS CycleLock 7.3.10 (8c / 16G)" \
  -enable-kvm \
  -cpu host \
  -smp 8,sockets=1,cores=4,threads=2 \
  -m 16G \
  -object memory-backend-memfd,id=clmem,size=16G,share=on \
  -numa node,memdev=clmem \
  -kernel "${BZIMAGE}" \
  -initrd "${INITRD}" \
  -append "console=tty0 console=ttyS0,115200 cyclelock.mode=${CL_MODE} cyclelock.lockdown=${CL_LOCKDOWN} cyclelock.reseed_ms=2000 cyclelock.window_pages=64 nokaslr=0" \
  -drive "file=${OVERLAY_FILE},format=qcow2,if=virtio,cache=unsafe,snapshot=on" \
  -device virtio-vga,xres=1280,yres=800 \
  -display "${DISPLAY_OPT}" \
  -device usb-ehci \
  -device usb-tablet \
  -device usb-kbd \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0 \
  -serial mon:stdio
