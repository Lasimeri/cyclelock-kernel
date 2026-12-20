/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_CYCLELOCK_H
#define _LINUX_CYCLELOCK_H

#include <linux/types.h>
#include <linux/mm_types.h>

struct task_struct;
struct vm_area_struct;
struct vm_fault;
struct page;
struct cl_mm_ctx;

#ifdef CONFIG_SECURITY_CYCLELOCK

/* Per-syscall lockless ChaCha20 keystream draw for kernel stack randomization */
u32 cyclelock_kstack_entropy(void);

/* Per-context-switch execution step and lockless dormant Blackbox stash */
void cyclelock_sched_switch(struct task_struct *prev, struct task_struct *next);

/* Post-rq-unlock workqueue dispatch for stashed Blackbox mm (called after finish_lock_switch) */
void cyclelock_sched_post_switch(void);

/* mm_struct lifecycle teardown (wipes keys, tags, and cancels seal work) */
void cyclelock_mm_free(struct mm_struct *mm);

/* SOFTLEAF_CYCLELOCK page-fault authenticated ChaCha20-Poly1305 decryption */
vm_fault_t cyclelock_handle_fault(struct vm_fault *vmf);

/* Restore a sealed PTE to present during fork() copy_nonpresent_pte() */
int cyclelock_restore_pte(struct vm_area_struct *vma, unsigned long addr,
			  pte_t *ptep, pte_t orig_pte);

/* Cryptographically wipe page and release metadata during zap_nonpresent_ptes() */
void cyclelock_zap_page(struct mm_struct *mm, unsigned long addr,
			struct page *page);

#else /* !CONFIG_SECURITY_CYCLELOCK */

static inline u32 cyclelock_kstack_entropy(void)
{
	return 0;
}

static inline void cyclelock_sched_switch(struct task_struct *prev,
					  struct task_struct *next)
{
}

static inline void cyclelock_sched_post_switch(void)
{
}

static inline void cyclelock_mm_free(struct mm_struct *mm)
{
}

static inline vm_fault_t cyclelock_handle_fault(struct vm_fault *vmf)
{
	return VM_FAULT_SIGBUS;
}

static inline int cyclelock_restore_pte(struct vm_area_struct *vma,
					unsigned long addr, pte_t *ptep,
					pte_t orig_pte)
{
	return -EINVAL;
}

static inline void cyclelock_zap_page(struct mm_struct *mm, unsigned long addr,
				      struct page *page)
{
}

#endif /* CONFIG_SECURITY_CYCLELOCK */
#endif /* _LINUX_CYCLELOCK_H */
