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
TTY_SOCK="${REPO_DIR}/build/vm-tty.sock"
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

gcc -O2 -Wall -Wextra -Werror "${REPO_DIR}/userspace/cyclelock-vncview.c" -o "${VIEWER}" -lSDL2
[ -f "${INITRD}" ] && [ -f "${DISK_IMG}" ] || "${REPO_DIR}/scripts/build-vm-live-disk-initrd.sh"

# Clean any prior instance on VNC port 5959 without matching this shell
pkill -f "[v]nc 127.0.0.1:${VNC_DISP}" 2>/dev/null || true
pkill -f "[c]yclelock-vncview 127.0.0.1 ${VNC_PORT}" 2>/dev/null || true
pkill -f "[s]ocat.*vm-tty.sock" 2>/dev/null || true
sleep 0.3

rm -f "${SERIAL_LOG}" "${TTY_SOCK}"

# Auto-select hardware Virgl OpenGL (RTX 3090 Ti) if QEMU GL modules are installed;
# otherwise use 64 MiB VGA/bochs-drm with Mesa llvmpipe OpenGL inside the guest.
GPU_ARGS=(-vga none -device "VGA,vgamem_mb=64")
DISPLAY_ARGS=(-vnc "127.0.0.1:${VNC_DISP}" -display none)
USE_VNCVIEW=1
if qemu-system-x86_64 -device help 2>/dev/null | grep -q 'name "virtio-vga-gl"'; then
  if qemu-system-x86_64 -display help 2>/dev/null | grep -q '^sdl$'; then
    GPU_ARGS=(-vga none -device "virtio-vga-gl")
    DISPLAY_ARGS=(-display "sdl,gl=on")
    USE_VNCVIEW=0
    echo "==> Hardware OpenGL (Virgl via virtio-vga-gl + SDL GL) enabled!"
  elif qemu-system-x86_64 -display help 2>/dev/null | grep -q '^egl-headless$'; then
    GPU_ARGS=(-vga none -device "virtio-vga-gl")
    DISPLAY_ARGS=(-display "egl-headless,rendernode=/dev/dri/renderD128" -vnc "127.0.0.1:${VNC_DISP}")
    echo "==> Hardware OpenGL (Virgl via virtio-vga-gl + egl-headless/VNC) enabled!"
  fi
fi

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
  "${GPU_ARGS[@]}" \
  "${DISPLAY_ARGS[@]}" \
  -device usb-ehci \
  -device usb-tablet \
  -device usb-kbd \
  -chardev "socket,id=vmterm,path=${TTY_SOCK},server=on,wait=off" \
  -device virtio-serial-pci \
  -device virtconsole,chardev=vmterm,name=console \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0 \
  -serial "file:${SERIAL_LOG}" \
  -monitor none </dev/null >/dev/null 2>&1 &
QPID=$!
echo "QEMU_PID=${QPID}"

# Wait for VNC socket to open then launch visible SDL2 window + native copy/paste Konsole
sleep 1
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-1}"
export DISPLAY="${DISPLAY:-:0}"

if [ "${USE_VNCVIEW}" = "1" ]; then
  "${VIEWER}" 127.0.0.1 "${VNC_PORT}" "CachyOS CycleLock 7.3.10 VM (8c/16G) [Ctrl+Shift+V: Paste]" >/dev/null 2>&1 &
  VPID=$!
  echo "VIEWER_PID=${VPID}"
fi

if command -v konsole >/dev/null 2>&1 && command -v socat >/dev/null 2>&1; then
  konsole --separate -p tabtitle="CycleLock VM Terminal (Copy/Paste)" -e \
    bash -c "printf '\033]2;CycleLock VM Terminal (Full Copy/Paste via /dev/hvc0)\007CycleLock VM interactive terminal (/dev/hvc0) -- native Ctrl+Shift+C / Ctrl+Shift+V\nWaiting for guest shell (~15s on boot)... Press Ctrl+] to detach.\n\n'; while [ ! -S '${TTY_SOCK}' ]; do sleep 0.2; done; exec socat -,raw,echo=0,escape=0x1d UNIX-CONNECT:'${TTY_SOCK}'" >/dev/null 2>&1 &
  TPID=$!
  echo "TERM_PID=${TPID}"
fi

echo "TTY_SOCK=${TTY_SOCK}"
echo "SERIAL_LOG=${SERIAL_LOG}"
echo "DISK_OVERLAY_FILE=${DISK_IMG}"
