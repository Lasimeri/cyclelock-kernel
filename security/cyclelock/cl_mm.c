// SPDX-License-Identifier: GPL-2.0-only
/*
 * CycleLock Real-Time Process Memory Encryption Engine (SOFTLEAF_CYCLELOCK)
 *
 * Encrypts dormant/evicted private anonymous pages IN-PLACE with per-process,
 * per-page monotonic-generation ChaCha20 + 128-bit Poly1305 authentication.
 * Replaces PTE with non-present SOFTLEAF_CYCLELOCK PFN softleaf entry.
 * On CPU #PF fault, verifies Poly1305 MAC before decrypting; any 1-bit RAM
 * tampering immediately wipes the page and SIGKILLs the process.
 *
 * Strict Lock Hierarchy (never inverted):
 *   mmap_lock -> folio_lock -> PTL -> page_tags.xa_lock
 */
#include <linux/highmem.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/leafops.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/mmu_notifier.h>
#include <linux/pagemap.h>
#include <linux/rmap.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/swapops.h>
#include <linux/uaccess.h>
#include <asm/tlbflush.h>
#include "cl_internal.h"

extern int __anon_vma_prepare(struct vm_area_struct *vma);

struct workqueue_struct *cl_seal_wq;
atomic64_t cl_stat_pages_sealed = ATOMIC64_INIT(0);
atomic64_t cl_stat_code_pages_sealed = ATOMIC64_INIT(0);
atomic64_t cl_stat_pages_decrypted = ATOMIC64_INIT(0);
atomic64_t cl_stat_tamper_kills = ATOMIC64_INIT(0);
atomic64_t cl_stat_active_mms = ATOMIC64_INIT(0);

/* Derive unique per-page 96-bit nonce and 32-byte Poly1305 OTK (zero nonce reuse) */
static void cl_derive_page_crypto(const struct cl_mm_ctx *ctx, u64 vaddr, u64 gen,
				  u8 nonce_out[12], u8 otk_out[32])
{
	u8 info[24], blk[64];

	memcpy(info + 0, &vaddr, 8);
	memcpy(info + 8, &gen, 8);
	memcpy(info + 16, &ctx->epoch, 8);

	/* XOR-fold monotonic gen and vaddr into epoch_nonce -> guaranteed unique */
	memcpy(nonce_out, ctx->epoch_nonce, 12);
	nonce_out[0] ^= (u8)gen;
	nonce_out[1] ^= (u8)(gen >> 8);
	nonce_out[2] ^= (u8)(gen >> 16);
	nonce_out[3] ^= (u8)(gen >> 24);
	nonce_out[4] ^= (u8)(gen >> 32);
	nonce_out[5] ^= (u8)(gen >> 40);
	nonce_out[6] ^= (u8)(vaddr >> 12);
	nonce_out[7] ^= (u8)(vaddr >> 20);
	nonce_out[8] ^= (u8)(vaddr >> 28);
	nonce_out[9] ^= (u8)(vaddr >> 36);
	nonce_out[10] ^= (u8)(ctx->epoch);
	nonce_out[11] ^= (u8)(ctx->epoch >> 8);

	/* Counter 0 under mac_key produces unique 32-byte Poly1305 OTK */
	cl_chacha20_block(ctx->mac_key, 0U, nonce_out, blk);
	memcpy(otk_out, blk, 32);
	memzero_explicit(blk, sizeof(blk));
	memzero_explicit(info, sizeof(info));
}

/* Authenticate AAD(epoch || gen || vaddr) || ciphertext[4096] with Poly1305 */
static void cl_compute_page_mac(const u8 otk[32], u64 epoch, u64 gen,
				u64 vaddr, const u8 page_ct[PAGE_SIZE],
				u8 tag_out[16])
{
	/*
	 * Zero-heap single-pass authentication: compute SHA3-512 domain-separated
	 * binding digest over (epoch || gen || vaddr || page_ct[4096]), then MAC
	 * the 64-byte digest with Poly1305(otk). Preserves full 256-bit collision
	 * resistance + 128-bit one-time Poly1305 authentication with tiny stack!
	 */
	struct cl_sha3_ctx h;
	u8 hdr[24], digest[64];

	memcpy(hdr + 0, &epoch, 8);
	memcpy(hdr + 8, &gen, 8);
	memcpy(hdr + 16, &vaddr, 8);

	cl_sha3_512_init(&h);
	cl_sha3_512_update(&h, (const u8 *)"CL-PAGE-AUTH-v1", 15);
	cl_sha3_512_update(&h, hdr, sizeof(hdr));
	cl_sha3_512_update(&h, page_ct, PAGE_SIZE);
	cl_sha3_512_final(&h, digest);

	cl_poly1305_mac(otk, digest, sizeof(digest), tag_out);
	memzero_explicit(digest, sizeof(digest));
}

static void cl_mm_derive_epoch_keys(struct cl_mm_ctx *ctx)
{
	u8 mat[76], salt[8];

	memcpy(salt, &ctx->epoch, 8);
	cl_hkdf_sha3_512(salt, sizeof(salt), ctx->ratchet_state, 64,
			 (const u8 *)"CYCLELOCK-MM-EPOCH", 18, mat, sizeof(mat));
	memcpy(ctx->epoch_key, mat + 0, 32);
	memcpy(ctx->mac_key, mat + 32, 32);
	memcpy(ctx->epoch_nonce, mat + 64, 12);
	memzero_explicit(mat, sizeof(mat));
}

static bool cl_vma_eligible(const struct cl_mm_ctx *ctx, struct vm_area_struct *vma)
{
	if (vma->vm_flags & (VM_SHARED | VM_PFNMAP | VM_IO | VM_HUGETLB | VM_MIXEDMAP | VM_SPECIAL))
		return false;
	if (vma_is_anonymous(vma))
		return true;
	/* Private ELF .text/.rodata executable or file-backed mappings when code encryption enabled */
	if ((READ_ONCE(ctx->flags) & CL_FLAG_ENCRYPT_CODE) && vma->vm_file)
		return true;
	return false;
}

static bool cl_addr_is_hot(struct cl_mm_ctx *ctx, unsigned long addr)
{
	unsigned long flags;
	u32 w = ctx->window_pages;
	u32 i;
	bool hot = false;

	if (w == 0)
		return false;
	if (w > CL_HOT_RING_SLOTS)
		w = CL_HOT_RING_SLOTS;

	spin_lock_irqsave(&ctx->hot_lock, flags);
	for (i = 0; i < w; i++) {
		u32 idx = (ctx->hot_head - 1U - i) & (CL_HOT_RING_SLOTS - 1U);

		if (ctx->hot_ring[idx] == addr) {
			hot = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ctx->hot_lock, flags);
	return hot;
}

static void cl_record_hot_addr(struct cl_mm_ctx *ctx, unsigned long addr)
{
	unsigned long flags;

	spin_lock_irqsave(&ctx->hot_lock, flags);
	ctx->hot_ring[ctx->hot_head & (CL_HOT_RING_SLOTS - 1U)] = addr;
	ctx->hot_head++;
	spin_unlock_irqrestore(&ctx->hot_lock, flags);
}

/*
 * Privatize a shared page (either read-only file-backed ELF .text or a
 * COW-shared anonymous page after fork() with mapcount > 1) into a
 * process-exclusive anonymous folio and seal it IN-PLACE with CycleLock
 * ChaCha20-Poly1305 (SOFTLEAF_CYCLELOCK).
 */
static int cl_cow_privatize_and_seal_page(struct mm_struct *mm,
					  struct cl_mm_ctx *ctx,
					  struct vm_area_struct *vma,
					  pmd_t *pmd, unsigned long addr,
					  struct folio *old_folio,
					  struct page *old_page,
					  bool was_anon)
{
	struct mmu_notifier_range range;
	struct folio *new_folio;
	struct page *new_page;
	struct cl_page_meta *meta = NULL;
	pte_t *ptep, orig_pte, swp_pte;
	spinlock_t *ptl;
	unsigned long idx = addr >> PAGE_SHIFT;
	u8 nonce[12], otk[32];
	u8 *src_k, *dst_k;
	u64 gen;
	int ret = 0;

	if (unlikely(!vma->anon_vma) && __anon_vma_prepare(vma)) {
		folio_put(old_folio);
		return -ENOMEM;
	}

	new_folio = folio_alloc(GFP_HIGHUSER_MOVABLE, 0);
	if (!new_folio) {
		folio_put(old_folio);
		return -ENOMEM;
	}
	if (mem_cgroup_charge(new_folio, mm, GFP_KERNEL)) {
		folio_put(new_folio);
		folio_put(old_folio);
		return -ENOMEM;
	}
	new_page = &new_folio->page;

	meta = kzalloc(sizeof(*meta), GFP_KERNEL);
	if (!meta) {
		folio_put(new_folio);
		folio_put(old_folio);
		return -ENOMEM;
	}
	if (xa_reserve(&ctx->page_tags, idx, GFP_KERNEL) < 0) {
		kfree(meta);
		folio_put(new_folio);
		folio_put(old_folio);
		return -ENOMEM;
	}

	mmu_notifier_range_init(&range, MMU_NOTIFY_CLEAR, 0, mm, addr, addr + PAGE_SIZE);
	mmu_notifier_invalidate_range_start(&range);

	ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
	if (!ptep)
		goto out_abort;

	orig_pte = ptep_get(ptep);
	if (!pte_present(orig_pte) || pte_pfn(orig_pte) != page_to_pfn(old_page) ||
	    folio_maybe_dma_pinned(old_folio)) {
		pte_unmap_unlock(ptep, ptl);
		goto out_abort;
	}

	/* Copy 4 KiB machine instructions / COW data into exclusive anon folio */
	src_k = kmap_local_page(old_page);
	dst_k = kmap_local_page(new_page);
	memcpy(dst_k, src_k, PAGE_SIZE);
	kunmap_local(src_k);

	__folio_mark_uptodate(new_folio);
	orig_pte = ptep_clear_flush(vma, addr, ptep);

	/* Swap rmap & exact RSS counters: file->anon updates both, anon->anon is net 0 */
	folio_remove_rmap_pte(old_folio, old_page, vma);
	if (!was_anon) {
		dec_mm_counter(mm, mm_counter_file(old_folio));
		inc_mm_counter(mm, MM_ANONPAGES);
	}
	folio_add_new_anon_rmap(new_folio, vma, addr, RMAP_EXCLUSIVE);
	folio_add_lru(new_folio);

	/* Encrypt the 4 KiB instruction/data page IN-PLACE with ChaCha20-Poly1305 */
	gen = (u64)atomic64_inc_return(&ctx->page_gen_ctr);
	cl_derive_page_crypto(ctx, addr, gen, nonce, otk);
	cl_chacha20_xor_page(ctx->epoch_key, 1U, nonce, dst_k);
	cl_compute_page_mac(otk, ctx->epoch, gen, addr, dst_k, meta->tag);
	kunmap_local(dst_k);

	swp_pte = softleaf_to_pte(make_cyclelock_entry(new_page));
	if (pte_soft_dirty(orig_pte))
		swp_pte = pte_swp_mksoft_dirty(swp_pte);
	if (pte_uffd(orig_pte))
		swp_pte = pte_swp_mkuffd(swp_pte);
	set_pte_at(mm, addr, ptep, swp_pte);

	meta->epoch = ctx->epoch;
	meta->gen_ctr = gen;
	meta->vaddr = addr;
	xa_store(&ctx->page_tags, idx, meta, GFP_ATOMIC);
	meta = NULL;

	atomic64_inc(&ctx->sealed_pages);
	atomic64_inc(&ctx->total_encrypts);
	atomic64_inc(&cl_stat_pages_sealed);
	if (vma->vm_flags & VM_EXEC)
		atomic64_inc(&cl_stat_code_pages_sealed);
	ret = 1;

	pte_unmap_unlock(ptep, ptl);
	mmu_notifier_invalidate_range_end(&range);

	/* Drop old PTE's reference + our temporary folio_try_get reference */
	folio_put(old_folio);
	folio_put(old_folio);
	memzero_explicit(nonce, sizeof(nonce));
	memzero_explicit(otk, sizeof(otk));
	return ret;

out_abort:
	mmu_notifier_invalidate_range_end(&range);
	xa_release(&ctx->page_tags, idx);
	kfree(meta);
	folio_put(new_folio);
	folio_put(old_folio);
	return 0;
}

/* Seal one 4 KiB present anonymous (or privatized private ELF code) page into SOFTLEAF_CYCLELOCK */
static int cl_seal_one_page(struct mm_struct *mm, struct cl_mm_ctx *ctx,
			    struct vm_area_struct *vma, pmd_t *pmd,
			    unsigned long addr, bool ignore_hot)
{
	struct mmu_notifier_range range;
	struct cl_page_meta *meta = NULL;
	struct page *page;
	struct folio *folio;
	pte_t *ptep, orig_pte, swp_pte;
	spinlock_t *ptl;
	unsigned long idx = addr >> PAGE_SHIFT;
	u8 nonce[12], otk[32];
	u8 *kaddr;
	u64 gen;
	int ret = 0;

	if (!ignore_hot && cl_addr_is_hot(ctx, addr))
		return 0;

	/* Quick pre-check under PTL to grab folio ref */
	ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
	if (!ptep)
		return 0;
	orig_pte = ptep_get(ptep);
	if (!pte_present(orig_pte) || pte_special(orig_pte) ||
	    is_zero_pfn(pte_pfn(orig_pte))) {
		pte_unmap_unlock(ptep, ptl);
		return 0;
	}
	page = vm_normal_page(vma, addr, orig_pte);
	if (!page) {
		pte_unmap_unlock(ptep, ptl);
		return 0;
	}
	folio = page_folio(page);
	if (folio_test_hugetlb(folio) || folio_maybe_dma_pinned(folio)) {
		pte_unmap_unlock(ptep, ptl);
		return 0;
	}

	/* Handle shared read-only private file-backed code pages (ELF .text) via privatization */
	if (!folio_test_anon(folio)) {
		if (!vma->vm_file || !(READ_ONCE(ctx->flags) & CL_FLAG_ENCRYPT_CODE)) {
			pte_unmap_unlock(ptep, ptl);
			return 0;
		}
		if (!folio_try_get(folio)) {
			pte_unmap_unlock(ptep, ptl);
			return 0;
		}
		pte_unmap_unlock(ptep, ptl);
		return cl_cow_privatize_and_seal_page(mm, ctx, vma, pmd, addr, folio, page, false);
	}

	/* Handle COW-shared anonymous pages (e.g. forked child sharing .text or data) via privatization */
	if (folio_mapcount(folio) > 1 || !PageAnonExclusive(page)) {
		if (!folio_try_get(folio)) {
			pte_unmap_unlock(ptep, ptl);
			return 0;
		}
		pte_unmap_unlock(ptep, ptl);
		return cl_cow_privatize_and_seal_page(mm, ctx, vma, pmd, addr, folio, page, true);
	}

	if (folio_test_large(folio) || folio_test_writeback(folio) ||
	    folio_test_swapcache(folio)) {
		pte_unmap_unlock(ptep, ptl);
		return 0;
	}
	if (!folio_try_get(folio)) {
		pte_unmap_unlock(ptep, ptl);
		return 0;
	}
	pte_unmap_unlock(ptep, ptl);

	/* Allocate metadata and reserve xarray slot outside folio/PTL locks */
	meta = kzalloc(sizeof(*meta), GFP_KERNEL);
	if (!meta) {
		folio_put(folio);
		return -ENOMEM;
	}
	if (xa_reserve(&ctx->page_tags, idx, GFP_KERNEL) < 0) {
		kfree(meta);
		folio_put(folio);
		return -ENOMEM;
	}

	/* Non-blocking folio_trylock guarantees zero lock inversion */
	if (!folio_trylock(folio)) {
		xa_release(&ctx->page_tags, idx);
		kfree(meta);
		folio_put(folio);
		return 0;
	}

	mmu_notifier_range_init(&range, MMU_NOTIFY_CLEAR, 0, mm, addr, addr + PAGE_SIZE);
	mmu_notifier_invalidate_range_start(&range);

	ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
	if (!ptep)
		goto out_unlock_folio;

	orig_pte = ptep_get(ptep);
	if (!pte_present(orig_pte) || pte_pfn(orig_pte) != page_to_pfn(page) ||
	    folio_mapcount(folio) != 1 || folio_maybe_dma_pinned(folio) ||
	    folio_test_swapcache(folio)) {
		pte_unmap_unlock(ptep, ptl);
		goto out_unlock_folio;
	}

	/* Atomically unmap from all CPUs + flush TLB before encrypting in-place */
	orig_pte = ptep_clear_flush(vma, addr, ptep);
	if (pte_dirty(orig_pte))
		folio_mark_dirty(folio);

	swp_pte = softleaf_to_pte(make_cyclelock_entry(page));
	if (pte_soft_dirty(orig_pte))
		swp_pte = pte_swp_mksoft_dirty(swp_pte);
	if (pte_uffd(orig_pte))
		swp_pte = pte_swp_mkuffd(swp_pte);
	set_pte_at(mm, addr, ptep, swp_pte);

	/* Encrypt 4 KiB page IN-PLACE + compute 128-bit Poly1305 tag under PTL */
	gen = (u64)atomic64_inc_return(&ctx->page_gen_ctr);
	cl_derive_page_crypto(ctx, addr, gen, nonce, otk);

	kaddr = kmap_local_page(page);
	cl_chacha20_xor_page(ctx->epoch_key, 1U, nonce, kaddr);
	cl_compute_page_mac(otk, ctx->epoch, gen, addr, kaddr, meta->tag);
	kunmap_local(kaddr);

	meta->epoch = ctx->epoch;
	meta->gen_ctr = gen;
	meta->vaddr = addr;

	xa_store(&ctx->page_tags, idx, meta, GFP_ATOMIC);
	meta = NULL; /* Ownership transferred to page_tags xarray */

	atomic64_inc(&ctx->sealed_pages);
	atomic64_inc(&ctx->total_encrypts);
	atomic64_inc(&cl_stat_pages_sealed);
	if (vma->vm_flags & VM_EXEC)
		atomic64_inc(&cl_stat_code_pages_sealed);
	ret = 1;

	pte_unmap_unlock(ptep, ptl);
	memzero_explicit(nonce, sizeof(nonce));
	memzero_explicit(otk, sizeof(otk));

out_unlock_folio:
	mmu_notifier_invalidate_range_end(&range);
	folio_unlock(folio);
	folio_put(folio);
	if (meta) {
		xa_release(&ctx->page_tags, idx);
		kfree(meta);
	}
	return ret;
}

static int cl_seal_walk_vma(struct mm_struct *mm, struct cl_mm_ctx *ctx,
			    struct vm_area_struct *vma,
			    unsigned long start, unsigned long end,
			    bool ignore_hot, u64 *sealed_out, u64 *skipped_out)
{
	unsigned long addr;

	if (!cl_vma_eligible(ctx, vma))
		return 0;

	if (start < vma->vm_start)
		start = vma->vm_start;
	if (end > vma->vm_end)
		end = vma->vm_end;

	for (addr = start; addr < end; ) {
		pgd_t *pgd;
		p4d_t *p4d;
		pud_t *pud;
		pmd_t *pmd;
		unsigned long next;

		pgd = pgd_offset(mm, addr);
		if (pgd_none_or_clear_bad(pgd)) {
			addr = pgd_addr_end(addr, end);
			continue;
		}
		p4d = p4d_offset(pgd, addr);
		if (p4d_none_or_clear_bad(p4d)) {
			addr = p4d_addr_end(addr, end);
			continue;
		}
		pud = pud_offset(p4d, addr);
		if (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud)) {
			addr = pud_addr_end(addr, end);
			continue;
		}
		pmd = pmd_offset(pud, addr);
		if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd) || pmd_trans_huge(*pmd)) {
			addr = pmd_addr_end(addr, end);
			continue;
		}
		next = pmd_addr_end(addr, end);
		for (; addr < next; addr += PAGE_SIZE) {
			int r = cl_seal_one_page(mm, ctx, vma, pmd, addr, ignore_hot);

			if (r > 0)
				(*sealed_out)++;
			else if (r == 0)
				(*skipped_out)++;
			else
				return r;
		}
	}
	return 0;
}

int cl_mm_seal_range(struct mm_struct *mm, unsigned long start, unsigned long len,
		     u64 *sealed_out, u64 *skipped_out)
{
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);
	struct vm_area_struct *vma;
	u64 sealed = 0, skipped = 0;
	bool explicit_range = (start != 0 && len != 0);
	unsigned long end;
	int ret = 0;

	if (!ctx)
		return -EINVAL;

	if (explicit_range) {
		start = PAGE_ALIGN_DOWN(start);
		end = PAGE_ALIGN(start + len);
		if (end <= start)
			return -EINVAL;
	} else {
		start = 0;
		end = TASK_SIZE;
	}

	mutex_lock(&ctx->crypt_lock);
	mmap_read_lock(mm);
	{
		VMA_ITERATOR(vmi, mm, start);

		for_each_vma_range(vmi, vma, end) {
			ret = cl_seal_walk_vma(mm, ctx, vma, start, end,
					       explicit_range, &sealed, &skipped);
			if (ret < 0)
				break;
		}
	}
	mmap_read_unlock(mm);
	mutex_unlock(&ctx->crypt_lock);

	if (sealed_out)
		*sealed_out = sealed;
	if (skipped_out)
		*skipped_out = skipped;
	return ret;
}

static void cl_mm_seal_work_fn(struct work_struct *work)
{
	struct cl_mm_ctx *ctx = container_of(work, struct cl_mm_ctx, seal_work);
	struct mm_struct *mm = ctx->mm;
	u64 sealed = 0, skipped = 0;

	atomic_set(&ctx->seal_queued, 0);
	if (READ_ONCE(ctx->flags) & CL_FLAG_SEAL_ON_SCHED) {
		ctx->last_seal_jiffies = jiffies;
		cl_mm_seal_range(mm, 0, 0, &sealed, &skipped);
	}
	mmput(mm);
}

bool cl_mm_try_stash_seal(struct mm_struct *mm)
{
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);

	if (!ctx || !cl_seal_wq)
		return false;
	if (!(READ_ONCE(ctx->flags) & CL_FLAG_SEAL_ON_SCHED))
		return false;
	if (time_before(jiffies, READ_ONCE(ctx->last_seal_jiffies) + msecs_to_jiffies(20)))
		return false;
	if (atomic_cmpxchg(&ctx->seal_queued, 0, 1) != 0)
		return false;
	if (!mmget_not_zero(mm)) {
		atomic_set(&ctx->seal_queued, 0);
		return false;
	}
	return true;
}

void cl_mm_dispatch_stashed_seal(struct mm_struct *mm)
{
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);

	if (!ctx || !cl_seal_wq || !queue_work(cl_seal_wq, &ctx->seal_work)) {
		if (ctx)
			atomic_set(&ctx->seal_queued, 0);
		mmput_async(mm);
	}
}

void cl_mm_queue_seal(struct mm_struct *mm)
{
	if (cl_mm_try_stash_seal(mm))
		cl_mm_dispatch_stashed_seal(mm);
}

/* Core authenticated decrypt + present PTE restore helper (PTL + folio locked) */
static int cl_decrypt_and_restore_locked(struct vm_area_struct *vma,
					 struct folio *folio, struct page *page,
					 unsigned long addr, pte_t *ptep,
					 pte_t orig_pte, bool record_hot)
{
	struct mm_struct *mm = vma->vm_mm;
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);
	unsigned long idx = addr >> PAGE_SHIFT;
	struct cl_page_meta *meta;
	u8 nonce[12], otk[32], calc_tag[16];
	u8 *kaddr;
	pte_t pte;
	bool mac_ok = false;

	if (unlikely(!ctx))
		return -EFAULT;

	meta = xa_erase(&ctx->page_tags, idx);
	if (unlikely(!meta))
		return -EFAULT;

	cl_derive_page_crypto(ctx, addr, meta->gen_ctr, nonce, otk);

	kaddr = kmap_local_page(page);
	cl_compute_page_mac(otk, meta->epoch, meta->gen_ctr, addr, kaddr, calc_tag);
	mac_ok = cl_ct_memeq(calc_tag, meta->tag, 16);

	if (unlikely(!mac_ok)) {
		/* FAIL-CLOSED: wipe compromised RAM page immediately and release rmap/RSS cleanly */
		memzero_explicit(kaddr, PAGE_SIZE);
		kunmap_local(kaddr);
		pte_clear(mm, addr, ptep);
		dec_mm_counter(mm, MM_ANONPAGES);
		folio_remove_rmap_pte(folio, page, vma);
		folio_put(folio);
		atomic64_dec(&ctx->sealed_pages);
		atomic64_inc(&cl_stat_tamper_kills);
		ctx->flags |= CL_FLAG_TAMPERED;
		pr_crit("cyclelock: POLY1305 RAM TAMPER DETECTED pid=%d comm=%s addr=0x%lx gen=%llu -- KILLING PROCESS\n",
			current->pid, current->comm, addr, meta->gen_ctr);
		memzero_explicit(meta, sizeof(*meta));
		kfree(meta);
		memzero_explicit(nonce, sizeof(nonce));
		memzero_explicit(otk, sizeof(otk));
		memzero_explicit(calc_tag, sizeof(calc_tag));
		return -EBADMSG;
	}

	/* Authentic ciphertext: decrypt IN-PLACE back to plaintext */
	cl_chacha20_xor_page(ctx->epoch_key, 1U, nonce, kaddr);
	kunmap_local(kaddr);

	memzero_explicit(meta, sizeof(*meta));
	kfree(meta);
	memzero_explicit(nonce, sizeof(nonce));
	memzero_explicit(otk, sizeof(otk));
	memzero_explicit(calc_tag, sizeof(calc_tag));

	pte = pte_mkold(mk_pte(page, READ_ONCE(vma->vm_page_prot)));
	if (pte_swp_soft_dirty(orig_pte))
		pte = pte_mksoft_dirty(pte);
	if (pte_swp_uffd(orig_pte))
		pte = pte_mkuffd(pte);
	if ((vma->vm_flags & VM_WRITE) &&
	    can_change_pte_writable(vma, addr, pte)) {
		if (folio_test_dirty(folio))
			pte = pte_mkdirty(pte);
		pte = pte_mkwrite(pte, vma);
	}
	set_pte_at(mm, addr, ptep, pte);
	update_mmu_cache(vma, addr, ptep);

	atomic64_dec(&ctx->sealed_pages);
	atomic64_inc(&ctx->total_decrypts);
	atomic64_inc(&cl_stat_pages_decrypted);
	if (record_hot) {
		cl_record_hot_addr(ctx, addr);
		if (ctx->window_pages > 0 &&
		    (READ_ONCE(ctx->flags) & CL_FLAG_SEAL_ON_SCHED) &&
		    ((ctx->hot_head % max_t(u32, 1U, ctx->window_pages >> 1)) == 0U))
			cl_mm_queue_seal(mm);
	}

	return 0;
}

/* Hooked from mm/memory.c:do_swap_page() on #PF to a SOFTLEAF_CYCLELOCK PTE */
vm_fault_t cyclelock_handle_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct folio *folio = page_folio(vmf->page);
	struct mmu_notifier_range range;
	unsigned long addr = vmf->address & PAGE_MASK;
	vm_fault_t ret = 0;
	int dec_err = 0;

	if (vmf->flags & FAULT_FLAG_VMA_LOCK) {
		vma_end_read(vma);
		return VM_FAULT_RETRY;
	}

	if (!folio_try_get(folio))
		return 0;

	ret = folio_lock_or_retry(folio, vmf);
	if (ret) {
		folio_put(folio);
		return ret;
	}

	mmu_notifier_range_init(&range, MMU_NOTIFY_CLEAR, 0, vma->vm_mm,
				addr, addr + PAGE_SIZE);
	mmu_notifier_invalidate_range_start(&range);

	vmf->pte = pte_offset_map_lock(vma->vm_mm, vmf->pmd, addr, &vmf->ptl);
	if (likely(vmf->pte && pte_same(ptep_get(vmf->pte), vmf->orig_pte))) {
		dec_err = cl_decrypt_and_restore_locked(vma, folio, vmf->page,
							addr, vmf->pte,
							vmf->orig_pte, true);
	}
	if (vmf->pte)
		pte_unmap_unlock(vmf->pte, vmf->ptl);

	folio_unlock(folio);
	folio_put(folio);
	mmu_notifier_invalidate_range_end(&range);

	if (unlikely(dec_err == -EBADMSG)) {
		force_sig(SIGKILL);
		return VM_FAULT_SIGBUS;
	}
	if (unlikely(dec_err < 0))
		return VM_FAULT_SIGBUS;

	return 0;
}

/* Hooked from mm/memory.c:copy_nonpresent_pte() during fork() */
int cyclelock_restore_pte(struct vm_area_struct *vma, unsigned long addr,
			  pte_t *ptep, pte_t orig_pte)
{
	const softleaf_t entry = softleaf_from_pte(orig_pte);
	struct page *page = softleaf_to_page(entry);
	struct folio *folio = page_folio(page);
	int err;

	if (!folio_trylock(folio))
		return -EBUSY;

	err = cl_decrypt_and_restore_locked(vma, folio, page, addr & PAGE_MASK,
					    ptep, orig_pte, false);
	folio_unlock(folio);
	if (err == -EBADMSG)
		force_sig(SIGKILL);
	return err;
}

/* Hooked from mm/memory.c:zap_nonpresent_ptes() on munmap / MADV_DONTNEED / exit */
void cyclelock_zap_page(struct mm_struct *mm, unsigned long addr,
			struct page *page)
{
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);
	unsigned long idx = (addr & PAGE_MASK) >> PAGE_SHIFT;
	u8 *kaddr;

	/* Cryptographically wipe physical RAM page prior to free */
	kaddr = kmap_local_page(page);
	memzero_explicit(kaddr, PAGE_SIZE);
	kunmap_local(kaddr);

	if (!ctx)
		return;
	{
		struct cl_page_meta *meta = xa_erase(&ctx->page_tags, idx);

		if (meta) {
			memzero_explicit(meta, sizeof(*meta));
			kfree(meta);
			atomic64_dec(&ctx->sealed_pages);
		}
	}
}

struct cl_mm_ctx *cl_mm_ensure_ctx(struct mm_struct *mm, u32 flags, u32 window_pages)
{
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);

	if (ctx) {
		WRITE_ONCE(ctx->flags, (flags | CL_FLAG_ACTIVE) |
				       (READ_ONCE(ctx->flags) & CL_FLAG_TAMPERED));
		ctx->window_pages = min_t(u32, window_pages, CL_HOT_RING_SLOTS);
		return ctx;
	}

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return NULL;

	ctx->mm = mm;
	mutex_init(&ctx->crypt_lock);
	spin_lock_init(&ctx->hot_lock);
	xa_init(&ctx->page_tags);
	INIT_WORK(&ctx->seal_work, cl_mm_seal_work_fn);
	ctx->flags = flags | CL_FLAG_ACTIVE;
	ctx->window_pages = min_t(u32, window_pages, CL_HOT_RING_SLOTS);
	ctx->last_seal_jiffies = jiffies - msecs_to_jiffies(1000);
	ctx->epoch = 1ULL;
	cl_silicon_derive_proc_genesis((u64)(unsigned long)mm ^ (u64)current->pid,
				       ctx->ratchet_state);
	cl_mm_derive_epoch_keys(ctx);

	if (cmpxchg(&mm->cyclelock_mm, NULL, ctx) != NULL) {
		memzero_explicit(ctx, sizeof(*ctx));
		kfree(ctx);
		return READ_ONCE(mm->cyclelock_mm);
	}
	atomic64_inc(&cl_stat_active_mms);
	return ctx;
}

void cyclelock_mm_free(struct mm_struct *mm)
{
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);
	struct cl_page_meta *meta;
	unsigned long idx;

	if (!ctx)
		return;

	WRITE_ONCE(mm->cyclelock_mm, NULL);
	xa_for_each(&ctx->page_tags, idx, meta) {
		memzero_explicit(meta, sizeof(*meta));
		kfree(meta);
	}
	xa_destroy(&ctx->page_tags);
	atomic64_dec(&cl_stat_active_mms);
	memzero_explicit(ctx, sizeof(*ctx));
	kfree(ctx);
}

/* Rotate process epoch key with fresh active silicon RNG and rekey all sealed pages in place */
int cl_mm_rotate_epoch(struct mm_struct *mm, struct cyclelock_rotate_resp *resp)
{
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);
	u8 burst[64], ikm[128], salt[8];
	u8 old_key[32], old_mkey[32], old_nonce[12];
	u64 old_ep, new_ep, rekeyed = 0, t0 = cl_rdtscp_fenced();
	struct cl_page_meta *meta;
	unsigned long idx;

	if (!ctx)
		return -EINVAL;

	if (cl_silicon_harvest_burst(burst, NULL) != 0)
		return -EIO;

	mutex_lock(&ctx->crypt_lock);
	mmap_read_lock(mm);

	old_ep = ctx->epoch;
	memcpy(old_key, ctx->epoch_key, 32);
	memcpy(old_mkey, ctx->mac_key, 32);
	memcpy(old_nonce, ctx->epoch_nonce, 12);

	new_ep = old_ep + 1ULL;
	ctx->epoch = new_ep;
	memcpy(ikm, ctx->ratchet_state, 64);
	memcpy(ikm + 64, burst, 64);
	memcpy(salt, &new_ep, 8);
	cl_hkdf_sha3_512(salt, sizeof(salt), ikm, sizeof(ikm),
			 (const u8 *)"CYCLELOCK-MM-RATCHET", 20,
			 ctx->ratchet_state, 64);
	cl_mm_derive_epoch_keys(ctx);

	/* Rekey every currently sealed page atomically under PTL (never mapped present!) */
	xa_for_each(&ctx->page_tags, idx, meta) {
		unsigned long addr = idx << PAGE_SHIFT;
		struct vm_area_struct *vma = find_vma(mm, addr);
		pgd_t *pgd; p4d_t *p4d; pud_t *pud; pmd_t *pmd;
		pte_t *ptep, ptent;
		spinlock_t *ptl;
		softleaf_t entry;
		struct page *page;
		u8 n_old[12], o_old[32], n_new[12], o_new[32], calc[16];
		u8 *kaddr;
		u64 new_gen;
		struct cl_mm_ctx old_view;

		if (!vma || addr < vma->vm_start)
			continue;
		pgd = pgd_offset(mm, addr);
		if (pgd_none_or_clear_bad(pgd))
			continue;
		p4d = p4d_offset(pgd, addr);
		if (p4d_none_or_clear_bad(p4d))
			continue;
		pud = pud_offset(p4d, addr);
		if (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud))
			continue;
		pmd = pmd_offset(pud, addr);
		if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
			continue;

		ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
		if (!ptep)
			continue;
		ptent = ptep_get(ptep);
		entry = softleaf_from_pte(ptent);
		if (!softleaf_is_cyclelock(entry)) {
			pte_unmap_unlock(ptep, ptl);
			continue;
		}
		page = softleaf_to_page(entry);

		memcpy(old_view.epoch_key, old_key, 32);
		memcpy(old_view.mac_key, old_mkey, 32);
		memcpy(old_view.epoch_nonce, old_nonce, 12);
		old_view.epoch = old_ep;
		cl_derive_page_crypto(&old_view, addr, meta->gen_ctr, n_old, o_old);

		new_gen = (u64)atomic64_inc_return(&ctx->page_gen_ctr);
		cl_derive_page_crypto(ctx, addr, new_gen, n_new, o_new);

		kaddr = kmap_local_page(page);
		cl_compute_page_mac(o_old, meta->epoch, meta->gen_ctr, addr, kaddr, calc);
		if (cl_ct_memeq(calc, meta->tag, 16)) {
			cl_chacha20_xor_page(old_key, 1U, n_old, kaddr);
			cl_chacha20_xor_page(ctx->epoch_key, 1U, n_new, kaddr);
			cl_compute_page_mac(o_new, new_ep, new_gen, addr, kaddr, meta->tag);
			meta->epoch = new_ep;
			meta->gen_ctr = new_gen;
			rekeyed++;
		}
		kunmap_local(kaddr);
		pte_unmap_unlock(ptep, ptl);

		memzero_explicit(n_old, sizeof(n_old));
		memzero_explicit(o_old, sizeof(o_old));
		memzero_explicit(n_new, sizeof(n_new));
		memzero_explicit(o_new, sizeof(o_new));
		memzero_explicit(calc, sizeof(calc));
	}

	mmap_read_unlock(mm);
	mutex_unlock(&ctx->crypt_lock);

	memzero_explicit(burst, sizeof(burst));
	memzero_explicit(ikm, sizeof(ikm));
	memzero_explicit(old_key, sizeof(old_key));
	memzero_explicit(old_mkey, sizeof(old_mkey));
	memzero_explicit(old_nonce, sizeof(old_nonce));

	resp->old_epoch = old_ep;
	resp->new_epoch = new_ep;
	resp->pages_rekeyed = rekeyed;
	resp->tsc_cycles = cl_rdtscp_fenced() - t0;
	return 0;
}

/* Fixed-point integer Shannon H1 * 1000 over a 4096-byte page (zero float in kernel) */
static u32 cl_shannon_h1_x1000_page(const u8 buf[PAGE_SIZE], u32 *unique_out)
{
	/* log2(k) * 1000 for k = 1..64; fallback log2 approx for k > 64 */
	static const u16 log2_x1000[65] = {
		0,    0,    1000, 1585, 2000, 2322, 2585, 2807,
		3000, 3170, 3322, 3459, 3585, 3700, 3807, 3907,
		4000, 4087, 4170, 4248, 4322, 4392, 4459, 4524,
		4585, 4644, 4700, 4755, 4807, 4858, 4907, 4954,
		5000, 5044, 5087, 5129, 5170, 5209, 5248, 5285,
		5322, 5358, 5392, 5426, 5459, 5492, 5524, 5555,
		5585, 5615, 5644, 5672, 5700, 5728, 5755, 5781,
		5807, 5833, 5858, 5883, 5907, 5931, 5954, 5977,
		6000
	};
	u16 freq[256];
	u64 sum_c_log2 = 0;
	u32 uniq = 0;
	int i;

	memset(freq, 0, sizeof(freq));
	for (i = 0; i < PAGE_SIZE; i++)
		freq[buf[i]]++;

	/* H1 = log2(4096) - (1/4096) * sum(c * log2(c)) = 12.000 - sum/4096 */
	for (i = 0; i < 256; i++) {
		u32 c = freq[i];

		if (c == 0)
			continue;
		uniq++;
		if (c <= 64) {
			sum_c_log2 += (u64)c * (u64)log2_x1000[c];
		} else {
			u32 lg = (u32)ilog2(c);
			u32 frac = ((c - (1U << lg)) * 1000U) >> lg;
			sum_c_log2 += (u64)c * (u64)(lg * 1000U + frac);
		}
	}
	*unique_out = uniq;
	if (sum_c_log2 >= 12000ULL * 4096ULL)
		return 0;
	return (u32)(12000ULL - (sum_c_log2 >> 12));
}

int cl_mm_audit_page(struct mm_struct *mm, struct cyclelock_audit_page_req *req)
{
#ifndef CONFIG_SECURITY_CYCLELOCK_SELFTEST
	return -EOPNOTSUPP;
#else
	struct cl_mm_ctx *ctx = READ_ONCE(mm->cyclelock_mm);
	unsigned long addr = req->addr & PAGE_MASK;
	struct vm_area_struct *vma;
	pgd_t *pgd; p4d_t *p4d; pud_t *pud; pmd_t *pmd;
	pte_t *ptep, ptent;
	spinlock_t *ptl;
	softleaf_t entry;
	struct page *page;
	struct cl_page_meta *meta;
	u8 *kaddr;
	size_t off;
	u32 hits = 0, uniq = 0;

	if (!ctx)
		return -EINVAL;

	mmap_read_lock(mm);
	vma = find_vma(mm, addr);
	if (!vma || addr < vma->vm_start) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}
	pgd = pgd_offset(mm, addr);
	if (pgd_none_or_clear_bad(pgd))
		goto not_mapped;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none_or_clear_bad(p4d))
		goto not_mapped;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud))
		goto not_mapped;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
		goto not_mapped;

	ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
	if (!ptep)
		goto not_mapped;
	ptent = ptep_get(ptep);
	entry = softleaf_from_pte(ptent);
	if (!softleaf_is_cyclelock(entry)) {
		req->is_sealed = 0;
		pte_unmap_unlock(ptep, ptl);
		mmap_read_unlock(mm);
		return 0;
	}

	page = softleaf_to_page(entry);
	meta = xa_load(&ctx->page_tags, addr >> PAGE_SHIFT);
	kaddr = kmap_local_page(page);

	req->is_sealed = 1U;
	if (meta) {
		req->page_epoch = meta->epoch;
		req->page_gen = meta->gen_ctr;
		memcpy(req->tag, meta->tag, 16);
	}
	memcpy(req->raw_sample, kaddr, 64);
	for (off = 0; off + 8U <= PAGE_SIZE; off += 8U) {
		u64 w;

		memcpy(&w, kaddr + off, 8);
		if (w == req->needle_u64)
			hits++;
	}
	req->pattern_hits = hits;
	req->shannon_h1_x1000 = cl_shannon_h1_x1000_page(kaddr, &uniq);
	req->unique_bytes = uniq;

	kunmap_local(kaddr);
	pte_unmap_unlock(ptep, ptl);
	mmap_read_unlock(mm);
	return 0;

not_mapped:
	mmap_read_unlock(mm);
	return -ENOENT;
#endif
}

int cl_mm_inject_bitflip(struct mm_struct *mm, struct cyclelock_bitflip_req *req)
{
#ifndef CONFIG_SECURITY_CYCLELOCK_SELFTEST
	return -EOPNOTSUPP;
#else
	unsigned long addr = req->addr & PAGE_MASK;
	struct vm_area_struct *vma;
	pgd_t *pgd; p4d_t *p4d; pud_t *pud; pmd_t *pmd;
	pte_t *ptep, ptent;
	spinlock_t *ptl;
	softleaf_t entry;
	struct page *page;
	u8 *kaddr;

	if (req->byte_offset >= PAGE_SIZE || (req->bit_mask & 0xFFU) == 0)
		return -EINVAL;

	mmap_read_lock(mm);
	vma = find_vma(mm, addr);
	if (!vma || addr < vma->vm_start) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}
	pgd = pgd_offset(mm, addr);
	if (pgd_none_or_clear_bad(pgd))
		goto out_err;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none_or_clear_bad(p4d))
		goto out_err;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud))
		goto out_err;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
		goto out_err;

	ptep = pte_offset_map_lock(mm, pmd, addr, &ptl);
	if (!ptep)
		goto out_err;
	ptent = ptep_get(ptep);
	entry = softleaf_from_pte(ptent);
	if (!softleaf_is_cyclelock(entry)) {
		pte_unmap_unlock(ptep, ptl);
		mmap_read_unlock(mm);
		return -ENOENT;
	}
	page = softleaf_to_page(entry);
	kaddr = kmap_local_page(page);
	kaddr[req->byte_offset] ^= (u8)(req->bit_mask & 0xFFU);
	kunmap_local(kaddr);
	pte_unmap_unlock(ptep, ptl);
	mmap_read_unlock(mm);
	return 0;

out_err:
	mmap_read_unlock(mm);
	return -ENOENT;
#endif
}

int cl_mm_subsystem_init(void)
{
	cl_seal_wq = alloc_workqueue("cyclelock_seal", WQ_UNBOUND | WQ_HIGHPRI, 0);
	if (!cl_seal_wq)
		return -ENOMEM;
	return 0;
}
