#!/usr/bin/env bash
# Build a minimal non-destructive overlay-root initramfs that mounts the mapped
# host XFS root disk strictly read-only (ro,nouuid,norecovery) beneath a 4 GiB
# RAM tmpfs overlayfs, injects cyclelockctl/cyclelock-exec, neutralizes GPU/fstab
# stalls inside the RAM overlay only, and switch_roots into real CachyOS systemd.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_INITRD="${REPO_DIR}/initramfs-cachyos-vm.cpio.gz"
BUSYBOX="/usr/lib/initcpio/busybox"

if [ ! -x "${BUSYBOX}" ]; then
  echo "ERROR: ${BUSYBOX} not found (install mkinitcpio-busybox)" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

mkdir -p "${STAGE}"/{bin,sbin,lib,lib64,usr/lib,usr/local/bin,proc,sys,dev,lower,upper,newroot,tmp}

cp -a "${BUSYBOX}" "${STAGE}/bin/busybox"
chmod 755 "${STAGE}/bin/busybox"
for cmd in sh ash mkdir sleep cat sed grep cp ln rm ls chmod mknod; do
  ln -sf busybox "${STAGE}/bin/${cmd}"
done
for ucmd in /usr/bin/mount /usr/bin/umount /usr/bin/switch_root; do
  cp -a "${ucmd}" "${STAGE}/bin/$(basename "${ucmd}")"
done

cp -a "${REPO_DIR}/userspace/cyclelockctl" "${STAGE}/usr/local/bin/cyclelockctl"
cp -a "${REPO_DIR}/userspace/cyclelock-exec" "${STAGE}/usr/local/bin/cyclelock-exec"
chmod 755 "${STAGE}"/bin/* "${STAGE}"/usr/local/bin/*

for bin in "${STAGE}/bin/busybox" "${STAGE}/bin/mount" "${STAGE}/bin/umount" "${STAGE}/bin/switch_root" "${STAGE}/usr/local/bin/cyclelockctl" "${STAGE}/usr/local/bin/cyclelock-exec"; do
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
echo "CycleLock CachyOS Memory-Mapped Overlay-Root Bootloader"
echo "================================================================"

ROOTDEV="/dev/vda2"
i=0
while [ ! -b "${ROOTDEV}" ] && [ "$i" -lt 50 ]; do
  sleep 0.1
  i=$((i + 1))
done

if [ ! -b "${ROOTDEV}" ]; then
  echo "ERROR: ${ROOTDEV} not found; available block devices:"
  ls -la /dev/vd* /dev/sd* /dev/nvme* 2>/dev/null || true
  exec /bin/sh
fi

echo "[cyclelock-vm] Mounting mapped host XFS root (${ROOTDEV}) strictly RO (norecovery,nouuid)..."
mount -t xfs -o ro,nouuid,norecovery "${ROOTDEV}" /lower || {
  echo "ERROR: XFS read-only mount failed; dropping to rescue shell"
  exec /bin/sh
}

echo "[cyclelock-vm] Mounting 4 GiB RAM tmpfs + overlayfs writable layer..."
mount -t tmpfs -o size=4G,mode=0755 tmpfs /upper
mkdir -p /upper/upper /upper/work
mount -t overlay overlay -o lowerdir=/lower,upperdir=/upper/upper,workdir=/upper/work /newroot

# Inject CycleLock userspace binaries into the RAM overlay only (host disk untouched)
mkdir -p /newroot/usr/local/bin
cp -a /usr/local/bin/cyclelockctl /newroot/usr/local/bin/cyclelockctl
cp -a /usr/local/bin/cyclelock-exec /newroot/usr/local/bin/cyclelock-exec
chmod 755 /newroot/usr/local/bin/cyclelockctl /newroot/usr/local/bin/cyclelock-exec

# Neutralize non-VM fstab mounts and NVIDIA-only services inside RAM overlay only
if [ -f /newroot/etc/fstab ]; then
  cat > /newroot/etc/fstab <<'FSTAB'
# CycleLock VM RAM-overlay fstab (host disk untouched)
tmpfs /tmp tmpfs defaults,noatime,mode=1777 0 0
FSTAB
fi

mkdir -p /newroot/etc/systemd/system
for svc in nvidia-persistenced.service nvidia-powerd.service nvidia-resume.service nvidia-suspend.service nvidia-hibernate.service systemd-remount-fs.service; do
  ln -sf /dev/null "/newroot/etc/systemd/system/${svc}"
done

# Avoid Xorg NVIDIA-pinned configs stalling VirtIO-GPU graphical boot
rm -f /newroot/etc/X11/xorg.conf /newroot/etc/X11/xorg.conf.d/*nvidia* 2>/dev/null || true

# Print CycleLock live status to console before handing off to CachyOS systemd
mkdir -p /sys/kernel/security
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || true
if [ -r /sys/kernel/security/cyclelock/status ]; then
  echo "--- CycleLock Kernel Status ---"
  cat /sys/kernel/security/cyclelock/status
fi
umount /sys/kernel/security 2>/dev/null || true

echo "[cyclelock-vm] Switching root to live CachyOS systemd on linux-7.3.10-cyclelock..."
umount /proc /sys
exec switch_root /newroot /sbin/init
INITEOF
chmod 755 "${STAGE}/init"

( cd "${STAGE}" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "${OUT_INITRD}" )
ls -lh "${OUT_INITRD}"
