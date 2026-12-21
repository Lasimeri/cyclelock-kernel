# cyclelock-kernel

Minimal-diff integration of [`cyclelock-rng`](https://github.com/Lasimeri/cyclelock-rng) (ARAKM v2 active-silicon RNG keying + CycleLock real-time ChaCha20-Poly1305 / FIPS 202 SHA3-512 engine) into **Linux 7.3.10** (latest stable as of `2026-12-20`), engineered as:

1. A **selectable CachyOS boot option** (`linux-cachyos-cyclelock`) via `cachyos/PKGBUILD` with **zero mass modification of the upstream kernel** (`12 files changed, 87 insertions(+), 9 deletions(-)` across the entire Linux `7.3.10` tree, with all logic isolated inside `security/cyclelock/`).
2. A **zero-sudo, non-destructive `8`-core / `16 GiB` memory-mapped QEMU/KVM live CachyOS VM launcher** (`scripts/run-live-vm.sh`) that mounts your running host root read-only via VirtIO-9P beneath a `16 GiB` sparse file-backed `ext4` overlay disk (`build/cyclelock-vm-disk.img`, `0` writes to host NVMe) and auto-boots **KDE Plasma 6 Wayland with OpenGL 4.6** (`bochs-drm` `64 MiB` VRAM + `/dev/udmabuf` + Mesa `llvmpipe`, or automatic RTX hardware Virgl OpenGL when `qemu-hw-display-virtio-vga-gl` is installed) alongside a native SDL2 GUI window (`userspace/cyclelock-vncview`, `Ctrl+Shift+V` clipboard paste) and a host Konsole `/dev/hvc0` interactive copy/paste terminal.
3. An optional block-device QCOW2 CoW launcher (`scripts/launch-cachyos-vm.sh`) for raw `/dev/nvme1n1` read-only overlay testing.

---

## Honest Silicon Physics Boundaries (What Software Can vs. Cannot Encrypt)

Every unbreachable hardware wall is stated explicitly without marketing spin:

| Boundary | Physical Silicon Reality | How `cyclelock-kernel` Addresses It |
| :--- | :--- | :--- |
| **x86-64 Instruction Decoder & Active L1i/L1d Cache Lines** | Commercial x86-64 cores (`AMD Ryzen 7 5800X`) decode raw x86-64 opcodes from L1i cache, not ChaCha20 ciphertext. Any single `4 KiB` code/data page actively executing on a core must be present/decrypted while executing. | Privatizes and encrypts **both** ELF `.text` executable instruction pages (`CL_FLAG_ENCRYPT_CODE`) and private anonymous data/stack/heap pages into authenticated `SOFTLEAF_CYCLELOCK` `ChaCha20-Poly1305` RAM (`H1=7.955`--`7.961 b/B`, `0` plaintext hits), keeping only a bounded active window decrypted and re-sealing automatically on context switch / eviction. |
| **L3-to-DRAM Bus Cache-Line Evictions & Kernel Ring-0 `.text`** | Software cannot sit physically between L3 cache and DDR4 DIMMs. On `AMD Ryzen 7 5800X`, `CPUID 0x8000001F` reports `SME=1, SEV=1, SEV-ES=1, C-bit=51, PhysAddrReduce=5, MaxEncryptedGuests=509`. | Enables `CONFIG_AMD_MEM_ENCRYPT=y` (`mem_encrypt=on`) for line-rate DRAM encryption in the AMD UMC when motherboard BIOS enables `SYSCFG[23]`. Note: AMD SME uses hardware PSP-managed AES-128-XEX (not programmable to ChaCha20); `cyclelock-kernel` reports live `hw_sme=0|1` truthfully in `/sys/kernel/security/cyclelock/status`. |
| **Residual RAM & CPU Register Leakage** | Freed kernel allocations, kernel stacks, and caller-saved CPU registers leak secrets if left unscrubbed. | Enables `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, `CONFIG_INIT_ON_FREE_DEFAULT_ON=y`, `CONFIG_ZERO_CALL_USED_REGS=y`, CycleLock per-syscall ChaCha20 kernel stack offset randomization (`randomize_kstack.h`), and explicit `memzero_explicit()` wipe on `cyclelock_zap_page()`, tamper kills, and `mm` teardown. |
| **Same-Ring-0 Compromised Hypervisor/Kernel** | A compromised ring-0 attacker with arbitrary read access to both `cl_mm_ctx->epoch_key` and ciphertext pages in the same address space can decrypt local pages. | `LSM_ID_CYCLELOCK = 114` enforces hard isolation against userspace/root cross-process memory attacks (`ptrace`, `/proc/pid/mem`, `process_vm_readv` all return `EPERM`/`EACCES`), disables core dumps (`TASK_DUMPABLE_OFF`), and supports `cyclelock.lockdown=1` (blocking `/dev/mem`, `/proc/kcore`, kprobes, hibernation). True ring-0-adversary resistance requires splitting shares across physically isolated TEE/MPC parties. |

---

## System Architecture

```text
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║  CYCLELOCK-KERNEL (LINUX 7.3.10) -- 12 CORE FILES (+87/-9 LINES) | ZERO AES-256 IN ENGINE    ║
╠══════════════════════════════════════════════════════════════════════════════════════════════╣
║                                                                                              ║
║  ┌──────────────────────────────────────────┐   ┌─────────────────────────────────────────┐  ║
║  │ HOST SILICON & HARDWARE DRAM LAYER       │   │ ARAKM v2 IN-KERNEL SILICON PLANE        │  ║
║  │ AMD Ryzen 7 5800X (Zen 3, 16T, 62 GiB)   │──▶│ security/cyclelock/cl_silicon.c + golay │  ║
║  │ CPUID 8000001F: SME=1 SEV=1 C-bit=51     │   │ RDRAND (190 cyc) + RDSEED (2774-3496)   │  ║
║  │ AMD SME (AES-128-XEX in UMC when BIOS    │   │ SP 800-90B RCT=2/APT<=6/stuck=0 (PASS)  │  ║
║  │ enables SYSCFG[23]) + PKU/SMEP/SMAP      │   │ Golay [24,12,8] 16KiB LUT + SHA3-512    │  ║
║  └────────────────────┬─────────────────────┘   └────────────────────┬────────────────────┘  ║
║                       │ hardware DRAM bus                            │ 512b ratchet + CRNG   ║
║                       ▼                                              ▼                       ║
║  ┌────────────────────────────────────────────────────────────────────────────────────────┐  ║
║  │ PER-EXECUTION-STEP HOOKS (security/cyclelock/cl_exec.c | Zero Mass Kernel Changes)     │  ║
║  │ - Every Syscall (randomize_kstack.h): lockless per-CPU ChaCha20 ring -> kstack offset  │  ║
║  │ - Every Context Switch (sched/core.c): lockless stash -> post-rq-unlock seal dispatch  │  ║
║  │ - LSM_ID_CYCLELOCK=114 (cl_lsm.c): blocks ptrace, /proc/pid/mem, vm_readv, coredumps   │  ║
║  │ - Hardening: init_on_alloc=1, init_on_free=1, zero_call_used_regs=1, lockdown=1        │  ║
║  └──────────────────────────────────────────┬─────────────────────────────────────────────┘  ║
║                                             │ sched-out / active-window / SEAL_NOW / execve  ║
║                                             ▼                                                ║
║  ┌────────────────────────────────────────────────────────────────────────────────────────┐  ║
║  │ SOFTLEAF_CYCLELOCK REAL-TIME RAM & CODE ENCRYPTION (security/cyclelock/cl_mm.c)        │  ║
║  │ - Encrypts private DATA + privatized ELF .text CODE pages IN-PLACE (AVX2 8-blk ChaCha) │  ║
║  │ - Unique monotonic gen nonce + SHA3-512/Poly1305 128b MAC per 4KiB page (zero reuse)   │  ║
║  │ - Verified KVM RAM: DATA H1=7.955 b/B (0/32768 hits) | .text CODE H1=7.959 b/B (0 hits)│  ║
║  │ - #PF fault decrypt: ~251k cyc/page | 1-bit DATA or .text tamper -> wipe + SIGKILL     │  ║
║  └────────────────────┬──────────────────────────────────────────────┬────────────────────┘  ║
║                       │ /dev/cyclelock + securityfs                  │ boot / VM option      ║
║                       ▼                                              ▼                       ║
║  ┌──────────────────────────────────────────┐   ┌─────────────────────────────────────────┐  ║
║  │ USERSPACE BLACKBOX CONTROL PLANE         │   │ CACHYOS BOOT & 8c/16G QEMU GUI VM       │  ║
║  │ cyclelockctl | cyclelock-exec (unmod ELF)│   │ cachyos/PKGBUILD (linux-cachyos-cl)     │  ║
║  │ cyclelock-verify: 28/28 PASS (optin+all) │   │ launch-cachyos-vm.sh: /dev/nvme1n1 RO   │  ║
║  └──────────────────────────────────────────┘   └─────────────────────────────────────────┘  ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝
```

---

## Minimal Core Kernel Diff (`patches/cyclelock-linux-7.3.10.patch`)

Only `12` upstream Linux `7.3.10` files are touched (`+87/-9` lines total = `0.0002%` of the kernel):

| Upstream File | Diff | Exact Purpose |
| :--- | :---: | :--- |
| `include/uapi/linux/lsm.h` | `+1` | Assign `LSM_ID_CYCLELOCK = 114` |
| `include/linux/swap.h` | `+10/-1` | Reserve `SWP_CYCLELOCK` non-swap PFN softleaf slot |
| `include/linux/leafops.h` | `+24` | `SOFTLEAF_CYCLELOCK`, `softleaf_is_cyclelock()`, `make_cyclelock_entry()` |
| `include/linux/mm_types.h` | `+3` | `struct cl_mm_ctx *cyclelock_mm` pointer on `struct mm_struct` |
| `include/linux/randomize_kstack.h` | `+8` | XOR CycleLock per-CPU ChaCha20 keystream into every syscall kstack offset |
| `kernel/fork.c` | `+5` | Zero `mm->cyclelock_mm` in `mm_init()`, wipe+free in `__mmdrop()` |
| `kernel/sched/core.c` | `+3` | Lockless `cyclelock_sched_switch()` in `context_switch()` + `cyclelock_sched_post_switch()` after `finish_lock_switch(rq)` |
| `mm/memory.c` | `+12/-1` | 3 hooks: `copy_nonpresent_pte()` (`fork`), `zap_nonpresent_ptes()` (wipe+free), `do_swap_page()` (`#PF` Poly1305+decrypt) |
| `mm/page_vma_mapped.c` | `+4/-2` | Recognize `SOFTLEAF_CYCLELOCK` PFN entries during rmap walks |
| `mm/rmap.c` | `+10` | Prevent silent unmap/migration of actively sealed `SOFTLEAF_CYCLELOCK` pages |
| `security/Kconfig` | `+6/-5` | Source `security/cyclelock/Kconfig` and enable `cyclelock` in default `CONFIG_LSM` |
| `security/Makefile` | `+1` | Build `security/cyclelock/` |

---

## Live QEMU/KVM Adversarial Verification Results (`v1.0.0`, `linux-7.3.10-cyclelock` `#8`)

Executed live in a real hardware-virtualized QEMU/KVM VM (`qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 1024M`) on `AMD Ryzen 7 5800X` with full `CONFIG_MEMCG=y`, `CONFIG_XFS_FS=y`, `CONFIG_BTRFS_FS=y`, `CONFIG_OVERLAY_FS=y`, `CONFIG_DRM_BOCHS=y`, `CONFIG_DRM_VIRTIO_GPU=y`, `CONFIG_DRM_FBDEV_EMULATION=y`, `CONFIG_UDMABUF=y`, `CONFIG_INPUT_UINPUT=y`, and `CONFIG_BLK_DEV_NVME=y` via `./scripts/verify-in-kvm.sh` (zero host reboot):

| Test ID | Adversarial / Functional Check | `cyclelock.mode=optin` | `cyclelock.mode=all lockdown=1` |
| :--- | :--- | :---: | :---: |
| **T0--T1** | `/dev/cyclelock`, FIPS 202 `SHA3-512` + RFC 8439 `ChaCha20-Poly1305` + AVX2 KAT, Golay `[24,12,8]`, SP 800-90B (`RCT=2`, `APT<=3`, `stuck=0`), syscall kstack draws (`+4,102`), sched steps (`>1,700`) | **PASS** | **PASS** |
| **T2** | In-kernel zero-plaintext masked 64-bit `CycleLock` ALU (`+`, `-`, `neg`, Beaver `*`, Goubin A2B/B2A `^` + Poly1305, `320` ops) | **PASS** (`206,644 cyc`) | **PASS** |
| **T3** | `64`-page (`256 KiB`) private DATA RAM encryption + raw physical RAM audit without decrypting | **PASS** (`0/32768` hits, `H1_mean=7.955 b/B`, `256/256` uniq) | **PASS** (`0/32768` hits, `H1_mean=7.955 b/B`, `256/256` uniq) |
| **T4** | Active-silicon epoch ratchet (`epoch 1 -> 2`), in-place rekey of `64/64` sealed pages without mapping plaintext | **PASS** (`31.5M cyc`, `gen 1 -> 65`) | **PASS** (`32.4M cyc`, `gen 1 -> 65`) |
| **T5** | Transparent `64`-page `#PF` Poly1305-verified ChaCha20 decryption recovery | **PASS** (`32,768/32,768` exact, `248,625 cyc/page`) | **PASS** (`32,768/32,768` exact, `250,247 cyc/page`) |
| **T6** | **Standalone ELF `.text` executable CPU instruction-page privatization & encryption + raw RAM opcode audit + direct CPU execution** | **PASS** (`0` opcode hits, `H1=7.952 b/B`, bit-exact execution) | **PASS** (`0` opcode hits, `H1=7.951 b/B`, bit-exact execution) |
| **T7** | **Adversarial 1-bit ELF `.text` code-injection tamper** -> Poly1305 catch BEFORE execution | **PASS** (`SIGKILL`, `tamper_kills 0->1`) | **PASS** (`SIGKILL`, `tamper_kills 0->1`) |
| **T8** | Context-switch hook (`cyclelock_sched_switch` + `cyclelock_sched_post_switch`) automatic dormant RAM sealing during sleep | **PASS** (`is_sealed=1`, `0` hits) | **PASS** (`is_sealed=1`, `H1=7.957 b/B`) |
| **T9** | `fork()` across sealed pages + **4-thread SMP concurrent seal & `#PF` fault race stress** | **PASS** (`0` deadlocks, `0` corruption) | **PASS** (`0` deadlocks, `0` corruption) |
| **T10** | Cross-process memory attacks (`ptrace`, `/proc/pid/mem`, `process_vm_readv`) even as UID 0 root | **PASS** (`EPERM`/`EACCES`/`EPERM`) | **PASS** (`EPERM`/`EACCES`/`EPERM`) |
| **T11** | **Adversarial 1-bit physical DATA RAM tamper** -> Poly1305 page wipe + `SIGKILL` | **PASS** (`SIGKILL`, `tamper_kills 1->2`) | **PASS** (`SIGKILL`, `tamper_kills 1->2`) |
| **T12** | Adversarial malformed / kernel-VA / overflow / OOB / zero-mask / NULL IOCTL fuzzing | **PASS** (`0` panics/oops) | **PASS** (`0` panics/oops) |
| **T13** | Unmodified standalone ELF binary (`/bin/standalone_worker`) launched under `cyclelock-exec` | **PASS** (`0x3917f09659432746`) | **PASS** (`0x3917f09659432746`) |
| **T14** | `20`-run interleaved `4 KiB` page seal + `#PF` decrypt spread (`3.8 GHz` invariant TSC) | **PASS** (seal med `244,375`, `#PF` med `247,783` cyc) | **PASS** (seal med `267,612`, `#PF` med `262,706` cyc) |
| **Kernel Health** | Total Assertions / Kernel Warnings / RSS Leaks / RCU Stalls | **`PASS=28 FAIL=0`**, `0` warnings (`1,839` sealed, `271` code pages) | **`PASS=28 FAIL=0`**, `0` warnings (`1,881` sealed, `261` code pages) |

### Live Interactive Desktop Endurance Soak (`linux-7.3.10-cyclelock` `#8`)

* **Workload:** Full CachyOS desktop running **KDE Plasma `6.8.4` Wayland + OpenGL `4.6` Core Profile** (`Mesa 26.3.2` `llvmpipe` via `/dev/udmabuf` + `bochs-drm` `64 MiB` atomic KMS, `8` vCPUs, `16 GiB` `memfd` RAM, RO 9p host root + `16 GiB` sparse `ext4` overlay disk).
* **Measured Duration & Health:** **`2h 57m 37s`** continuous runtime (`[10654.160683] reboot: Power down`, exit code `0`, `0` kernel `BUG:`, `0` `WARNING:`, `0` `Oops`, `0` RCU stalls, `0` OOMs, `0` host disk mutations).

---

## Quick Start

### 1. Run the Full 14-Test KVM Adversarial Verification Suite (No Reboot)

```sh
make -C userspace all tcc
./scripts/verify-in-kvm.sh
```

### 2. Boot Your Live Running CachyOS System Inside an 8-Core / 16 GiB RAM OpenGL QEMU GUI Window (Zero Sudo, Zero Host Writes)

Mounts host `/` read-only via VirtIO-9P beneath a `16 GiB` sparse file-backed `ext4` overlay (`build/cyclelock-vm-disk.img`), whites out host NVIDIA GLVND/GBM ICDs inside the VM overlay only, auto-starts **KDE Plasma 6 Wayland (OpenGL 4.6)** inside the SDL2 QEMU window (`Ctrl+Shift+V` / `Shift+Insert` pastes your host clipboard directly), and opens a companion host Konsole terminal connected to `/dev/hvc0` (`build/vm-tty.sock`) for full native bidirectional copy/paste:

```sh
# Launch 8-core / 16 GiB RAM OpenGL KDE VM (opt-in mode; pass --all for global Blackbox):
./scripts/run-live-vm.sh

# Optional: enable host GPU Virgl hardware OpenGL (auto-detected by run-live-vm.sh):
sudo pacman -S --needed qemu-hw-display-virtio-vga-gl qemu-ui-sdl qemu-ui-egl-headless
```

Inside the VM Konsole terminal (`/dev/hvc0`) or KDE Plasma terminal:

```sh
cyclelockctl status
cyclelockctl alu
cyclelock-exec -- /usr/bin/your-app
start-kde-vm     # Restart KDE Plasma 6 OpenGL on QEMU display (tty1) from Konsole
diag-kde-vm      # Inspect DRM / /dev/udmabuf / EGL / KWin journal
cyclelock-vm-ctl verify
```

### 3. Install as a Selectable CachyOS GRUB Boot Option (Beside Stock `linux-cachyos`)

```sh
./scripts/install-cachyos-boot.sh
# Then explicitly install the built package without removing stock linux-cachyos:
sudo pacman -U cachyos/linux-cachyos-cyclelock-*.pkg.tar.*
sudo mkinitcpio -p linux-cachyos-cyclelock
sudo grub-mkconfig -o /boot/grub/grub.cfg
```

---

## Repository Layout

* `security/cyclelock/`: Self-contained Linux `7.3.10` LSM & encryption subsystem (`Kconfig`, `Makefile`, `cl_internal.h`, `cl_crypto.c`, `cl_chacha20_avx2.c`, `cl_golay.c`, `cl_silicon.c`, `cl_exec.c`, `cl_mm.c`, `cl_lsm.c`).
* `include/linux/cyclelock.h`, `include/uapi/linux/cyclelock.h`: Kernel hook declarations and `/dev/cyclelock` IOCTL UAPI.
* `patches/cyclelock-linux-7.3.10.patch`: Exact `12`-file (`+87/-9` lines) surgical patch for stock Linux `7.3.10`.
* `userspace/`: `cyclelockctl.c`, `cyclelock-exec.c`, `cyclelock-verify.c`, `standalone_worker.c`, `cyclelock-vncview.c` (native SDL2 RFB 3.8 GUI viewer with clipboard paste), `cyclelock-vm-ctl.c` (VM-overlay-only `cyclelock-kde.service` dispatcher), `Makefile` (GCC `-O2 -Wall -Wextra -Werror` + TCC `-Wall -Werror`).
* `cachyos/`: `PKGBUILD` (`linux-cachyos-cyclelock` + headers), `config.cyclelock`, `linux-cachyos-cyclelock.preset`.
* `scripts/`: `apply-to-kernel.sh`, `verify-in-kvm.sh`, `build-vm-live-disk-initrd.sh`, `run-live-vm.sh`, `probe-kwin-opengl.sh`, `build-vm-overlay-initrd.sh`, `launch-cachyos-vm.sh`, `install-cachyos-boot.sh`.

## License

Kernel components (`security/cyclelock/`, `patches/`) are licensed under `GPL-2.0-only`. Userspace tooling and packaging scripts are dual-licensed under `GPL-2.0-only OR MIT`.
