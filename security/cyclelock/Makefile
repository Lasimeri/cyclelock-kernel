# SPDX-License-Identifier: GPL-2.0-only
obj-$(CONFIG_SECURITY_CYCLELOCK) += cyclelock.o

cyclelock-y := cl_crypto.o cl_golay.o cl_silicon.o cl_exec.o cl_mm.o cl_lsm.o
cyclelock-$(CONFIG_SECURITY_CYCLELOCK_AVX2) += cl_chacha20_avx2.o

CFLAGS_cl_chacha20_avx2.o += $(CC_FLAGS_FPU) -mavx -mavx2 -O3
