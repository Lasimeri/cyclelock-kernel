# cyclelock-kernel

Minimal-diff integration of [`cyclelock-rng`](https://github.com/Lasimeri/cyclelock-rng) (ARAKM v2 active-silicon RNG keying + CycleLock real-time ChaCha20-Poly1305 / FIPS 202 SHA3-512 engine) into **Linux 7.3.10** (latest stable as of `2026-12-20`), engineered as a selectable CachyOS boot option (`linux-cachyos-cyclelock`) with zero mass modification of the upstream Linux kernel.

## Architectural Reality & Honest Threat-Model Boundaries

Every physical hardware wall is declared explicitly:

1. **CPU Instruction Fetch / Cache-Line Execution Bus Wall:** Pure software cannot transparently intercept every x86-64 instruction fetch or cache-line eviction into DRAM without binary translation or hardware memory-controller encryption. Any active working page currently executing on a CPU core must exist decrypted while executing in CPU cache/TLB.
2. **Hardware DRAM Line-Rate Layer (Defense-in-Depth):** On AMD Zen 3+ (`AMD Ryzen 7 5800X` verified via `CPUID 0x8000001F`: `SME=1`, `SEV=1`, `SEV-ES=1`, `C-bit=51`, `PhysAddrReduce=5`, `MaxEncryptedGuests=509`), `CONFIG_AMD_MEM_ENCRYPT_ACTIVE_BY_DEFAULT=y` (`mem_encrypt=on`) enables hardware DRAM encryption at line rate when motherboard firmware enables `SYSCFG[23]` (SMEE). Hardware SME uses PSP-managed AES-128-XEX and cannot be replaced by software ChaCha20 inside the memory controller.
3. **CycleLock Software-Controlled Zero-AES Real-Time Process & Kernel Execution Layer (`security/cyclelock/`):** Independently of firmware SME/TME support, `cyclelock-kernel` integrates pure **FIPS 202 `SHA3-512` + RFC 8439 `ChaCha20-Poly1305`** (zero AES-256) directly into every major Linux execution boundary via `< 150` lines of surgical hooks in existing kernel files:
   - **Plane 1 (Active Silicon RNG & Health Gate):** In-kernel `RDRAND` + `RDSEED` + `RDTSCP` + `RDPRU(APERF)` + NIST SP 800-90B (`RCT`/`APT`/stuck-word) fail-closed gate + Extended Binary Golay `[24,12,8]` fuzzy hardware-binding extractor feeding Linux CRNG and per-CPU CycleLock keystream rings.
   - **Per-Syscall Execution Step:** Replaces weak PRNG kernel-stack randomization with CycleLock per-CPU ChaCha20 keystream draws on every syscall entry, coupled with `CONFIG_ZERO_CALL_USED_REGS=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, and `CONFIG_INIT_ON_FREE_DEFAULT_ON=y`.
   - **Per-Context-Switch Execution Step:** Advances per-CPU/per-task CycleLock ratchet counters in `finish_task_switch()`, queues immediate asynchronous re-encryption of dormant blackbox process pages, and enforces speculative/FPU register hygiene.
   - **Real-Time Process RAM Encryption (`SOFTLEAF_CYCLELOCK` + `/dev/cyclelock`):** Transparent per-process anonymous page encryption via a dedicated Linux 7.3 `softleaf_t` entry (`SWP_CYCLELOCK`) and bounded Active Plaintext Window: dormant/evicted process pages are unmapped (`PRESENT=0`), encrypted in-place with ChaCha20 (unique per-page monotonic generation nonce) + authenticated with a 128-bit Poly1305 MAC tag, and transparently verified + decrypted on `#PF` fault (tamper -> immediate `SIGKILL` + audit alert).
   - **Blackbox LSM Enforcement (`LSM_ID_CYCLELOCK = 114`):** Blocks cross-process memory inspection (`ptrace`, `/proc/pid/mem`, `process_vm_readv`), disables core dumps (`SUID_DUMP_DISABLE`), enforces kernel confidentiality lockdown, and cryptographically wipes (`memzero_explicit`) all per-process key material on `task_free` / `exit`.
   - **Drop-In CachyOS Boot Option:** Ships a standalone `cachyos/PKGBUILD` (`linux-cachyos-cyclelock`) and `mkinitcpio` preset so GRUB presents `CachyOS Linux (CycleLock 7.3.10)` alongside the stock CachyOS kernel.

## Current Build Status (2026-12-20)

- [x] `cyclelock-rng` (`3db527b`) loaded into `xks-memory` and audited.
- [x] Host silicon `CPUID 0x8000001F` & `0x07` verified (`SME=1`, `SEV=1`, `SEV-ES=1`, `PKU=1`, `SMEP=1`, `SMAP=1`).
- [x] Upstream Linux `7.3.10` fetched and baselined; exact `softleaf_t` / `LSM` / `sched` / `kstack` / `random` hooks audited.
- [ ] `security/cyclelock/` in-kernel subsystem + minimal `< 150`-line kernel patch.
- [ ] Userspace `cyclelockctl`, `cyclelock-exec`, and adversarial RAM-entropy/tamper verification suite.
- [ ] Compiled `linux-7.3.10-cyclelock` `bzImage` live-booted and benchmarked in QEMU/KVM.
- [ ] CachyOS `PKGBUILD` and boot-option installer verified.
