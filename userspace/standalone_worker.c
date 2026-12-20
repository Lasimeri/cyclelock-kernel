/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * standalone_worker: Unmodified standalone ELF binary with ZERO knowledge of
 * CycleLock headers or ioctls. Launched under cyclelock-exec / cyclelock.mode=all
 * to prove transparent real-time code & data encryption on arbitrary programs.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint64_t compute_mix(const uint64_t *arr, size_t n)
{
	uint64_t acc = 0xCAFEBABE12345678ULL;
	size_t i;

	for (i = 0; i < n; i++) {
		acc ^= arr[i] + 0x9E3779B97F4A7C15ULL + (acc << 6) + (acc >> 2);
		acc = (acc << 13) | (acc >> 51);
	}
	return acc;
}

int main(void)
{
	enum { N = 8192 }; /* 64 KiB heap */
	uint64_t *heap = malloc(N * sizeof(uint64_t));
	uint64_t h1, h2;
	size_t i;

	if (!heap)
		return 2;
	for (i = 0; i < N; i++)
		heap[i] = (uint64_t)i * 0x517CC1B727220A95ULL ^ 0xA5A5A5A55A5A5A5AULL;

	h1 = compute_mix(heap, N);
	/* Sleep across scheduler quanta so CycleLock auto-seals code + heap pages */
	usleep(60000);
	h2 = compute_mix(heap, N);
	free(heap);

	if (h1 != h2) {
		fprintf(stderr, "STANDALONE_WORKER_MISMATCH 0x%llx != 0x%llx\n",
			(unsigned long long)h1, (unsigned long long)h2);
		return 3;
	}
	printf("STANDALONE_WORKER_OK checksum=0x%016llx\n", (unsigned long long)h2);
	return 0;
}
