#!/usr/bin/env bash
# Build non-destructive live CachyOS disk-mapped VM initramfs + 16 GiB sparse ext4
# overlay disk image. Zero sudo required; zero writes to host disk.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_INITRD="${REPO_DIR}/initramfs-cachyos-live.cpio.gz"
DISK_IMG="${REPO_DIR}/build/cyclelock-vm-disk.img"
BUSYBOX="/usr/lib/initcpio/busybox"

mkdir -p "${REPO_DIR}/build"

if [ ! -f "${DISK_IMG}" ]; then
  echo "==> Creating 16 GiB sparse file-backed ext4 overlay disk: ${DISK_IMG}"
  truncate -s 16G "${DISK_IMG}"
  mkfs.ext4 -q -F -L CYCLELOCK_VM "${DISK_IMG}"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

mkdir -p "${STAGE}"/{bin,sbin,lib,lib64,usr/lib,usr/local/bin,proc,sys,dev,lower,upper,newroot,tmp}

cp -a "${BUSYBOX}" "${STAGE}/bin/busybox"
chmod 755 "${STAGE}/bin/busybox"
for cmd in sh ash mkdir sleep cat sed grep cp ln rm ls chmod mknod chown echo uname; do
  ln -sf busybox "${STAGE}/bin/${cmd}"
done
for ucmd in /usr/bin/mount /usr/bin/umount /usr/bin/switch_root; do
  cp -a "${ucmd}" "${STAGE}/bin/$(basename "${ucmd}")"
done

cp -a "${REPO_DIR}/userspace/cyclelockctl" "${STAGE}/usr/local/bin/cyclelockctl"
cp -a "${REPO_DIR}/userspace/cyclelock-exec" "${STAGE}/usr/local/bin/cyclelock-exec"
cp -a "${REPO_DIR}/userspace/cyclelock-verify" "${STAGE}/usr/local/bin/cyclelock-verify"
cp -a "${REPO_DIR}/userspace/standalone_worker" "${STAGE}/usr/local/bin/standalone_worker"
cp -a "${REPO_DIR}/userspace/cyclelock-vm-ctl" "${STAGE}/usr/local/bin/cyclelock-vm-ctl"
chmod 755 "${STAGE}"/bin/* "${STAGE}"/usr/local/bin/*

for bin in "${STAGE}/bin/busybox" "${STAGE}/bin/mount" "${STAGE}/bin/umount" "${STAGE}/bin/switch_root" "${STAGE}"/usr/local/bin/*; do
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
export PATH=/bin:/sbin:/usr/local/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "================================================================"
echo "CachyOS Live Instance on linux-7.3.10-cyclelock (8c / 16 GiB)"
echo "================================================================"

# Mount host CachyOS root read-only via VirtIO-9P
mount -t 9p -o trans=virtio,version=9p2000.L,msize=262144,ro,cache=loose hostroot /lower || {
  echo "ERROR: 9p hostroot mount failed; dropping to shell"
  exec /bin/sh
}

# Wait for file-backed ext4 overlay disk /dev/vda
i=0
while [ ! -b /dev/vda ] && [ "$i" -lt 40 ]; do
  sleep 0.1
  i=$((i + 1))
done

if [ -b /dev/vda ]; then
  echo "[cyclelock-vm] Mounting file-backed ext4 overlay disk /dev/vda..."
  mount -t ext4 /dev/vda /upper || mount -t tmpfs -o size=6G,mode=0755 tmpfs /upper
else
  echo "[cyclelock-vm] Falling back to 6 GiB tmpfs overlay..."
  mount -t tmpfs -o size=6G,mode=0755 tmpfs /upper
fi

mkdir -p /upper/upper /upper/work
mount -t overlay overlay -o lowerdir=/lower,upperdir=/upper/upper,workdir=/upper/work /newroot

# Inject CycleLock binaries into the VM overlay disk only (host untouched)
mkdir -p /newroot/usr/local/bin
cp -a /usr/local/bin/cyclelockctl /newroot/usr/local/bin/cyclelockctl
cp -a /usr/local/bin/cyclelock-exec /newroot/usr/local/bin/cyclelock-exec
cp -a /usr/local/bin/cyclelock-verify /newroot/usr/local/bin/cyclelock-verify
cp -a /usr/local/bin/standalone_worker /newroot/usr/local/bin/standalone_worker
cp -a /usr/local/bin/cyclelock-vm-ctl /newroot/usr/local/bin/cyclelock-vm-ctl
chmod 755 /newroot/usr/local/bin/cyclelockctl /newroot/usr/local/bin/cyclelock-exec /newroot/usr/local/bin/cyclelock-verify /newroot/usr/local/bin/standalone_worker
chown 0:0 /newroot/usr/local/bin/cyclelock-vm-ctl
chmod 4755 /newroot/usr/local/bin/cyclelock-vm-ctl

# VM-local fstab + passwordless root/lasimeri shadow inside VM overlay only
cat > /newroot/etc/fstab <<'FSTAB'
# CycleLock VM file-overlay fstab (host disk untouched)
tmpfs /tmp tmpfs defaults,noatime,mode=1777 0 0
FSTAB

cat > /newroot/etc/shadow <<'SHADOW'
root::20000:0:99999:7:::
lasimeri::20000:0:99999:7:::
SHADOW
chmod 600 /newroot/etc/shadow

# Whiteout host NVIDIA GLVND/GBM/Vulkan ICDs inside VM overlay ONLY so Mesa OpenGL/EGL binds cleanly
rm -f /newroot/usr/share/glvnd/egl_vendor.d/10_nvidia.json \
      /newroot/usr/lib/gbm/nvidia-drm_gbm.so \
      /newroot/usr/share/vulkan/icd.d/nvidia_icd.json

# Allow VM user to open /dev/udmabuf for KWin OpenGL DMA-BUF surface sharing
mkdir -p /newroot/etc/udev/rules.d
cat > /newroot/etc/udev/rules.d/99-cyclelock-vm.rules <<'UDEV'
KERNEL=="udmabuf", MODE="0666"
UDEV

# Mask NVIDIA-only / host-mount units inside VM overlay so graphical/console boot never stalls
mkdir -p /newroot/etc/systemd/system
for svc in nvidia-persistenced.service nvidia-powerd.service nvidia-resume.service nvidia-suspend.service nvidia-hibernate.service systemd-remount-fs.service sddm.service display-manager.service; do
  ln -sf /dev/null "/newroot/etc/systemd/system/${svc}"
done

# Enable clean automatic login on tty1 right inside the visible QEMU window
mkdir -p /newroot/etc/systemd/system/getty@tty1.service.d
cat > /newroot/etc/systemd/system/getty@tty1.service.d/autologin.conf <<'AUTOLOG'
[Service]
ExecStart=
ExecStart=-/sbin/agetty -o '-p -f -- \\u' --noclear --autologin lasimeri %I $TERM
AUTOLOG

# Enable high-speed VirtIO console (hvc0) autologin for native host Konsole copy/paste
mkdir -p /newroot/etc/systemd/system/serial-getty@hvc0.service.d
cat > /newroot/etc/systemd/system/serial-getty@hvc0.service.d/autologin.conf <<'HVCLOG'
[Service]
ExecStart=
ExecStart=-/sbin/agetty -o '-p -f -- \\u' --noclear --autologin lasimeri %I xterm-256color
HVCLOG
mkdir -p /newroot/etc/systemd/system/getty.target.wants
ln -sf /usr/lib/systemd/system/serial-getty@.service \
  /newroot/etc/systemd/system/getty.target.wants/serial-getty@hvc0.service

# Bake 1-word KDE Plasma 6 OpenGL helpers + tty1 auto-start systemd launcher (works from BOTH Konsole hvc0 AND tty1!)
cat > /newroot/usr/local/bin/cyclelock-kde-session <<'KDESESS'
#!/bin/sh
set -u
export HOME=/home/lasimeri
export USER=lasimeri
export LOGNAME=lasimeri
export XDG_SESSION_TYPE=wayland
export XDG_CURRENT_DESKTOP=KDE
export KWIN_COMPOSE=O2
export KWIN_FORCE_SW_CURSOR=1
export __EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/50_mesa.json

# Auto-detect Virgl hardware OpenGL (virtio-vga-gl) vs Mesa llvmpipe OpenGL 4.6 (bochs-drm)
DRM_DRV=""
[ -e /sys/class/drm/card0/device/driver ] && DRM_DRV="$(readlink -f /sys/class/drm/card0/device/driver 2>/dev/null || true)"
case "${DRM_DRV}" in
  *virtio*) ;;
  *)
    export LIBGL_ALWAYS_SOFTWARE=1
    export GALLIUM_DRIVER=llvmpipe
    ;;
esac

systemctl --user cancel 2>/dev/null || true
systemctl --user reset-failed 2>/dev/null || true
kwriteconfig6 --file startkderc --group General --key systemdBoot false
exec /usr/lib/plasma-dbus-run-session-if-needed startplasma-wayland
KDESESS
chmod 755 /newroot/usr/local/bin/cyclelock-kde-session

cat > /newroot/etc/systemd/system/cyclelock-kde.service <<'KDESVC'
[Unit]
Description=CycleLock VM KDE Plasma 6 Wayland (OpenGL)
Conflicts=getty@tty1.service
After=systemd-user-sessions.service systemd-logind.service

[Service]
User=lasimeri
PAMName=login
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
TTYVTDisallocate=yes
StandardInput=tty
StandardOutput=journal
StandardError=journal
ExecStart=/usr/local/bin/cyclelock-kde-session
Restart=no

[Install]
WantedBy=multi-user.target
KDESVC

# Auto-start KDE Plasma 6 OpenGL on tty1 (QEMU GUI window) while Konsole /dev/hvc0 stays open for commands
mkdir -p /newroot/etc/systemd/system/multi-user.target.wants
ln -sf /etc/systemd/system/cyclelock-kde.service \
  /newroot/etc/systemd/system/multi-user.target.wants/cyclelock-kde.service

cat > /newroot/usr/local/bin/start-kde-vm <<'KDEVM'
#!/bin/sh
set -u
if [ -n "${XDG_VTNR:-}" ] && [ "${XDG_VTNR}" = "1" ]; then
  exec /usr/local/bin/cyclelock-kde-session
fi
echo "[start-kde-vm] Starting KDE Plasma 6 OpenGL on QEMU GUI window (tty1)..."
/usr/local/bin/cyclelock-vm-ctl start-kde
echo "[start-kde-vm] Dispatched! Check QEMU GUI window (logs: journalctl -u cyclelock-kde.service -f)."
KDEVM

cat > /newroot/usr/local/bin/stop-kde-vm <<'STOPKDE'
#!/bin/sh
/usr/local/bin/cyclelock-vm-ctl stop-kde
STOPKDE

cat > /newroot/usr/local/bin/diag-kde-vm <<'DIAGKDE'
#!/bin/sh
set -u
echo "=== DRM / UDMABUF / EGL ==="
ls -la /dev/dri/ /dev/udmabuf /usr/share/glvnd/egl_vendor.d/ 2>&1 || true
for d in /sys/class/drm/card*/device/driver; do
  [ -e "$d" ] && echo "DRIVER: $d -> $(readlink -f "$d")"
done
echo "=== CYCLELOCK-KDE SERVICE STATUS ==="
systemctl status cyclelock-kde.service --no-pager 2>&1 | head -n 20 || true
echo "=== CYCLELOCK-KDE JOURNAL ==="
journalctl -u cyclelock-kde.service -n 40 --no-pager 2>&1 || true
DIAGKDE

chmod 755 /newroot/usr/local/bin/start-kde-vm \
          /newroot/usr/local/bin/stop-kde-vm \
          /newroot/usr/local/bin/diag-kde-vm
ln -sf /usr/local/bin/start-kde-vm /newroot/usr/local/bin/start-kde-gl

# Add helpful login banner on tty1 and hvc0
cat > /newroot/etc/motd <<'MOTD'
===========================================================================
  CachyOS Live Memory-Mapped Instance -- Linux 7.3.10-cyclelock (8c / 16G)
  Disk: Host OS (RO 9p) + File-Backed Ext4 Overlay (/dev/vda) [0 host writes]
===========================================================================
  Copy/Paste:
    QEMU GUI window : Auto-boots KDE Plasma 6 OpenGL (Ctrl+Shift+V pastes)
    Konsole VM shell: Native Ctrl+Shift+C (copy out) & Ctrl+Shift+V (paste in)
  1-word commands (work right here in Konsole!):
    start-kde-vm           (Restart KDE Plasma 6 OpenGL on QEMU GUI window)
    stop-kde-vm            (Stop KDE Plasma 6 session)
    diag-kde-vm            (Inspect DRM/udmabuf/OpenGL & KWin journal)
    cyclelockctl status | cyclelockctl alu
    cyclelock-exec -- /usr/local/bin/standalone_worker
    cyclelock-vm-ctl verify (Run full 14-test CycleLock adversarial suite)
===========================================================================
MOTD

mkdir -p /sys/kernel/security
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || true
if [ -r /sys/kernel/security/cyclelock/status ]; then
  cat /sys/kernel/security/cyclelock/status
fi
umount /sys/kernel/security 2>/dev/null || true

umount /proc /sys
exec switch_root /newroot /sbin/init
INITEOF
chmod 755 "${STAGE}/init"

( cd "${STAGE}" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "${OUT_INITRD}" )
ls -lh "${OUT_INITRD}" "${DISK_IMG}"
