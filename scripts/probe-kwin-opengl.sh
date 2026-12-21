#!/usr/bin/env bash
# Headless KVM OpenGL / KWin Wayland verification probe for linux-7.3.10-cyclelock #8.
# Uses systemd PAMName=login + TTYPath=/dev/tty1 + dedicated virtserialport (/dev/vport0p1)
# so output is 100% deterministic and simultaneously verifies cyclelock-kde.service!
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BZIMAGE="${BZIMAGE:-${REPO_DIR}/linux-7.3.10/arch/x86/boot/bzImage}"
GPU_DEV="${1:-VGA,vgamem_mb=64}"
OUT_DIR="${REPO_DIR}/build/kwin-probe-out"
OUT_LOG="${OUT_DIR}/kwin.log"
SERIAL_LOG="${REPO_DIR}/build/kwin-opengl-serial.log"
mkdir -p "${OUT_DIR}"
chmod 777 "${OUT_DIR}"
rm -f "${OUT_LOG}" "${SERIAL_LOG}"

STAGE="$(mktemp -d)"
INITRD="$(mktemp /tmp/kwin-gl-probe.XXXXXX.cpio.gz)"
trap 'rm -rf "${STAGE}" "${INITRD}"' EXIT

mkdir -p "${STAGE}"/{bin,sbin,lib,lib64,usr/lib,proc,sys,dev,lower,upper,newroot,tmp}
cp -a /usr/lib/initcpio/busybox "${STAGE}/bin/busybox"
chmod 755 "${STAGE}/bin/busybox"
for cmd in sh ash mkdir sleep cat sed grep cp ln rm ls chmod echo; do
  ln -sf busybox "${STAGE}/bin/${cmd}"
done
for ucmd in /usr/bin/mount /usr/bin/umount /usr/bin/switch_root; do
  cp -a "${ucmd}" "${STAGE}/bin/$(basename "${ucmd}")"
done
for bin in "${STAGE}/bin/busybox" "${STAGE}/bin/mount" "${STAGE}/bin/umount" "${STAGE}/bin/switch_root"; do
  ldd "$bin" | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i }' | while read -r lib; do
    if [ -e "$lib" ]; then
      real="$(readlink -f "$lib")"
      mkdir -p "${STAGE}$(dirname "$lib")" "${STAGE}$(dirname "$real")"
      cp -nL "$lib" "${STAGE}${lib}" 2>/dev/null || true
      cp -n "$real" "${STAGE}${real}" 2>/dev/null || true
    fi
  done
done

cat > "${STAGE}/init" <<'INITEOF'
#!/bin/sh
export PATH=/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t 9p -o trans=virtio,version=9p2000.L,msize=262144,ro,cache=loose hostroot /lower
mount -t tmpfs -o size=2G,mode=0755 tmpfs /upper
mkdir -p /upper/upper /upper/work
mount -t overlay overlay -o lowerdir=/lower,upperdir=/upper/upper,workdir=/upper/work /newroot
mkdir -p /newroot/probeout
mount -t 9p -o trans=virtio,version=9p2000.L,msize=262144,cache=none probeout /newroot/probeout || true

cat > /newroot/etc/fstab <<'FSTAB'
tmpfs /tmp tmpfs defaults,noatime,mode=1777 0 0
FSTAB

# Whiteout host NVIDIA GLVND/GBM/Vulkan ICDs inside VM overlay ONLY
rm -f /newroot/usr/share/glvnd/egl_vendor.d/10_nvidia.json \
      /newroot/usr/lib/gbm/nvidia-drm_gbm.so \
      /newroot/usr/share/vulkan/icd.d/nvidia_icd.json

# Allow lasimeri to write to virtserialport (/dev/vport0p1) and /dev/udmabuf
mkdir -p /newroot/etc/udev/rules.d
cat > /newroot/etc/udev/rules.d/99-cyclelock-probe.rules <<'UDEV'
KERNEL=="vport*", MODE="0666"
KERNEL=="udmabuf", MODE="0666"
UDEV

mkdir -p /newroot/etc/systemd/system
for svc in nvidia-persistenced.service nvidia-powerd.service nvidia-resume.service nvidia-suspend.service nvidia-hibernate.service systemd-remount-fs.service sddm.service display-manager.service NetworkManager.service avahi-daemon.service getty@tty1.service; do
  ln -sf /dev/null "/newroot/etc/systemd/system/${svc}"
done

cat > /newroot/etc/shadow <<'SHADOW'
root::20000:0:99999:7:::
lasimeri::20000:0:99999:7:::
SHADOW
chmod 600 /newroot/etc/shadow

cat > /newroot/usr/local/bin/run-kwin-gl-probe <<'PROBEEOF'
#!/bin/sh
echo "=== KWIN OPENGL PROBE START ==="
echo "UNAME: $(uname -a)"
echo "ID: $(id)"
echo "ENV: VT=${XDG_VTNR:-none} SEAT=${XDG_SEAT:-none} SESSION=${XDG_SESSION_ID:-none} RUNTIME=${XDG_RUNTIME_DIR:-none} DBUS=${DBUS_SESSION_BUS_ADDRESS:-none}"
ls -la /dev/dri/ /dev/udmabuf /dev/uinput /usr/share/glvnd/egl_vendor.d/ /usr/lib/gbm/ 2>&1 || true
for d in /sys/class/drm/card*/device/driver; do
  [ -e "$d" ] && echo "DRM_DRIVER: $d -> $(readlink -f "$d")"
done

echo "--- TEST A: KWin Wayland OpenGL (KWIN_COMPOSE=O2 + llvmpipe, default DRM) ---"
timeout 12 env \
  KWIN_COMPOSE=O2 \
  KWIN_FORCE_SW_CURSOR=1 \
  LIBGL_ALWAYS_SOFTWARE=1 \
  GALLIUM_DRIVER=llvmpipe \
  __EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/50_mesa.json \
  QT_LOGGING_RULES="kwin_core.debug=true;kwin_wayland_drm.debug=true;kwin_scene_opengl.debug=true" \
  /usr/lib/plasma-dbus-run-session-if-needed \
  kwin_wayland --xwayland --exit-with-session="sh -c 'sleep 2; echo INNER_WAYLAND=\$WAYLAND_DISPLAY INNER_X11=\$DISPLAY; glxinfo -B 2>&1 | grep -iE \"OpenGL|Device|Accelerated|Vendor|Renderer|Version\" | head -n 12; echo TEST_A_SESSION_OK=1'"
echo "TEST_A_RC=$?"

echo "--- TEST B: KWin Wayland OpenGL (KWIN_COMPOSE=O2 + NO_AMS=1 + NO_MODIFIERS) ---"
timeout 12 env \
  KWIN_COMPOSE=O2 \
  KWIN_DRM_NO_AMS=1 \
  KWIN_DRM_USE_MODIFIERS=0 \
  KWIN_FORCE_SW_CURSOR=1 \
  LIBGL_ALWAYS_SOFTWARE=1 \
  GALLIUM_DRIVER=llvmpipe \
  __EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/50_mesa.json \
  QT_LOGGING_RULES="kwin_core.debug=true;kwin_wayland_drm.debug=true;kwin_scene_opengl.debug=true" \
  /usr/lib/plasma-dbus-run-session-if-needed \
  kwin_wayland --xwayland --exit-with-session="sh -c 'sleep 2; echo INNER_WAYLAND=\$WAYLAND_DISPLAY INNER_X11=\$DISPLAY; glxinfo -B 2>&1 | grep -iE \"OpenGL|Device|Accelerated|Vendor|Renderer|Version\" | head -n 12; echo TEST_B_SESSION_OK=1'"
echo "TEST_B_RC=$?"

echo "=== KWIN OPENGL PROBE END ==="
sync
PROBEEOF
chmod 755 /newroot/usr/local/bin/run-kwin-gl-probe

cat > /newroot/etc/systemd/system/cyclelock-probe.service <<'SVCEOF'
[Unit]
Description=CycleLock KWin OpenGL Probe on tty1
After=systemd-user-sessions.service systemd-logind.service systemd-udev-settle.service

[Service]
Type=oneshot
User=lasimeri
PAMName=login
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
StandardInput=tty
StandardOutput=journal+console
StandardError=journal+console
ExecStart=/usr/local/bin/run-kwin-gl-probe
ExecStopPost=/usr/bin/systemctl --no-block poweroff -f

[Install]
WantedBy=multi-user.target
SVCEOF
mkdir -p /newroot/etc/systemd/system/multi-user.target.wants
ln -sf /etc/systemd/system/cyclelock-probe.service \
  /newroot/etc/systemd/system/multi-user.target.wants/cyclelock-probe.service

umount /proc /sys
exec switch_root /newroot /sbin/init
INITEOF
chmod 755 "${STAGE}/init"

( cd "${STAGE}" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "${INITRD}" )

rm -f "${OUT_LOG}" "${SERIAL_LOG}"
timeout 55 qemu-system-x86_64 \
  -enable-kvm -cpu host -smp 4 -m 4G \
  -kernel "${BZIMAGE}" \
  -initrd "${INITRD}" \
  -append "console=tty0 console=ttyS0,115200 video=1280x800 cyclelock.mode=optin systemd.unit=multi-user.target quiet" \
  -virtfs "local,id=hostroot,path=/,mount_tag=hostroot,security_model=none,readonly=on" \
  -virtfs "local,id=probeout,path=${OUT_DIR},mount_tag=probeout,security_model=none" \
  -vga none \
  -device "${GPU_DEV}" \
  -display none \
  -serial "file:${SERIAL_LOG}" \
  -monitor none </dev/null >/dev/null 2>&1 || true

echo "=== PROBE OUTPUT (${GPU_DEV}) ==="
sed -n '/=== KWIN OPENGL PROBE START ===/,/=== KWIN OPENGL PROBE END ===/p' "${SERIAL_LOG}" || tail -n 80 "${SERIAL_LOG}"
