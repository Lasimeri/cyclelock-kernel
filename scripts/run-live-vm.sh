#!/usr/bin/env bash
# Launch live 8-core, 16 GiB memory-mapped RAM, file-backed disk instance of
# the running CachyOS system on linux-7.3.10-cyclelock and open a visible
# interactive QEMU GUI window on the host desktop (zero sudo, zero host writes).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BZIMAGE="${REPO_DIR}/linux-7.3.10/arch/x86/boot/bzImage"
INITRD="${REPO_DIR}/initramfs-cachyos-live.cpio.gz"
DISK_IMG="${REPO_DIR}/build/cyclelock-vm-disk.img"
VIEWER="${REPO_DIR}/userspace/cyclelock-vncview"
SERIAL_LOG="${REPO_DIR}/build/live-vm-serial.log"
VNC_DISP=59
VNC_PORT=$((5900 + VNC_DISP))
CL_MODE="${CL_MODE:-optin}"
CL_LOCKDOWN="${CL_LOCKDOWN:-0}"

for arg in "$@"; do
  case "$arg" in
    --all)   CL_MODE="all"; CL_LOCKDOWN="1" ;;
    --optin) CL_MODE="optin"; CL_LOCKDOWN="0" ;;
  esac
done

[ -x "${VIEWER}" ] || gcc -O2 -Wall -Wextra -Werror "${REPO_DIR}/userspace/cyclelock-vncview.c" -o "${VIEWER}" -lSDL2
[ -f "${INITRD}" ] && [ -f "${DISK_IMG}" ] || "${REPO_DIR}/scripts/build-vm-live-disk-initrd.sh"

# Clean any prior instance on VNC port 5959 without matching this shell
pkill -f "[v]nc 127.0.0.1:${VNC_DISP}" 2>/dev/null || true
pkill -f "[c]yclelock-vncview 127.0.0.1 ${VNC_PORT}" 2>/dev/null || true
sleep 0.3

rm -f "${SERIAL_LOG}"

echo "==> Starting 8-core / 16 GiB RAM memory-mapped QEMU/KVM VM on linux-7.3.10-cyclelock..."
qemu-system-x86_64 \
  -name "CachyOS CycleLock 7.3.10 (8c / 16G)" \
  -enable-kvm \
  -cpu host \
  -smp 8 \
  -m 16G \
  -object memory-backend-memfd,id=clmem,size=16G,share=on \
  -numa node,memdev=clmem \
  -kernel "${BZIMAGE}" \
  -initrd "${INITRD}" \
  -append "console=ttyS0,115200 console=tty0 video=1280x800 cyclelock.mode=${CL_MODE} cyclelock.lockdown=${CL_LOCKDOWN} cyclelock.reseed_ms=2000 cyclelock.window_pages=64 systemd.unit=multi-user.target" \
  -drive "file=${DISK_IMG},format=raw,if=virtio,cache=unsafe" \
  -virtfs "local,id=hostroot,path=/,mount_tag=hostroot,security_model=none,readonly=on" \
  -vga std \
  -vnc "127.0.0.1:${VNC_DISP}" \
  -display none \
  -device usb-ehci \
  -device usb-tablet \
  -device usb-kbd \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0 \
  -serial "file:${SERIAL_LOG}" \
  -monitor none </dev/null >/dev/null 2>&1 &
QPID=$!
echo "QEMU_PID=${QPID}"

# Wait for VNC socket to open then launch visible SDL2 window on user's desktop
sleep 1
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-1}"
export DISPLAY="${DISPLAY:-:0}"

"${VIEWER}" 127.0.0.1 "${VNC_PORT}" "CachyOS CycleLock 7.3.10 VM (8 cores / 16 GiB RAM)" >/dev/null 2>&1 &
VPID=$!
echo "VIEWER_PID=${VPID}"
echo "SERIAL_LOG=${SERIAL_LOG}"
echo "DISK_OVERLAY_FILE=${DISK_IMG}"
