#!/usr/bin/env bash
# Non-destructive CachyOS selectable boot option installer (builds pacman package,
# installs alongside existing linux-cachyos, and regenerates GRUB menu).
# Run explicitly by the user when ready to install on bare metal.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${REPO_DIR}/cachyos"

echo "==> Building linux-cachyos-cyclelock Arch/CachyOS package..."
_localmodcfg="${_localmodcfg:-yes}" makepkg -sf

echo "==> Ready to install alongside stock linux-cachyos:"
ls -lh linux-cachyos-cyclelock-*.pkg.tar.*
echo ""
echo "To install as a selectable GRUB boot option (does NOT overwrite stock linux-cachyos):"
echo "  sudo pacman -U ${REPO_DIR}/cachyos/linux-cachyos-cyclelock-*.pkg.tar.*"
echo "  sudo mkinitcpio -p linux-cachyos-cyclelock"
echo "  sudo grub-mkconfig -o /boot/grub/grub.cfg"
echo ""
echo "Optional GRUB kernel cmdline flags:"
echo "  mem_encrypt=on               (activate AMD SME DRAM encryption if BIOS SMEE enabled)"
echo "  cyclelock.mode=optin|all     (opt-in via cyclelock-exec OR system-wide auto-blackbox)"
echo "  cyclelock.lockdown=1         (block /dev/mem, /proc/kcore, kprobes, hibernation)"
echo "  cyclelock.reseed_ms=5000     (active silicon RNG global ratchet period)"
echo "  cyclelock.window_pages=64    (hot plaintext page cap per blackbox process)"
