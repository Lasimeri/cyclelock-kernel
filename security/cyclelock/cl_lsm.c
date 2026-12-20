// SPDX-License-Identifier: GPL-2.0-only
/*
 * CycleLock Linux Security Module (LSM_ID_CYCLELOCK = 114)
 * Enforces Blackbox process isolation (no ptrace, no /proc/pid/mem, no core
 * dumps, confidentiality lockdown), /dev/cyclelock control interface, and
 * /sys/kernel/security/cyclelock/status telemetry.
 */
#include <linux/binfmts.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/lsm_hooks.h>
#include <linux/miscdevice.h>
#include <linux/moduleparam.h>
#include <linux/sched/coredump.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <uapi/linux/lsm.h>
#include "cl_internal.h"

struct cl_task_sec {
	u32 inherit_flags;
	u32 inherit_window;
	u64 birth_tsc;
};

int cl_param_mode = IS_ENABLED(CONFIG_SECURITY_CYCLELOCK_DEFAULT_BLACKBOX) ? 1 : 0;
int cl_param_lockdown = 0;
int cl_param_reseed_ms = 5000;
int cl_param_window_pages = CL_DEFAULT_WINDOW;

static int __init cl_setup_mode(char *str)
{
	if (!str)
		return 0;
	if (!strcmp(str, "all") || !strcmp(str, "1"))
		cl_param_mode = 1;
	else
		cl_param_mode = 0;
	return 1;
}
__setup("cyclelock.mode=", cl_setup_mode);

static int __init cl_setup_lockdown(char *str)
{
	if (str && (!strcmp(str, "1") || !strcmp(str, "confidentiality")))
		cl_param_lockdown = 1;
	return 1;
}
__setup("cyclelock.lockdown=", cl_setup_lockdown);

static int __init cl_setup_reseed_ms(char *str)
{
	int val;

	if (str && kstrtoint(str, 10, &val) == 0 && val >= 250)
		cl_param_reseed_ms = val;
	return 1;
}
__setup("cyclelock.reseed_ms=", cl_setup_reseed_ms);

static int __init cl_setup_window(char *str)
{
	int val;

	if (str && kstrtoint(str, 10, &val) == 0 && val >= 0 && val <= CL_HOT_RING_SLOTS)
		cl_param_window_pages = val;
	return 1;
}
__setup("cyclelock.window_pages=", cl_setup_window);

static struct lsm_blob_sizes cl_blob_sizes __ro_after_init = {
	.lbs_task = sizeof(struct cl_task_sec),
};

static inline struct cl_task_sec *cl_task(const struct task_struct *task)
{
	return task->security + cl_blob_sizes.lbs_task;
}

static bool cl_task_is_blackbox(const struct task_struct *task)
{
	const struct cl_mm_ctx *ctx;

	if (!task || !task->mm)
		return false;
	ctx = READ_ONCE(task->mm->cyclelock_mm);
	return ctx && (READ_ONCE(ctx->flags) & CL_FLAG_ACTIVE);
}

static int cl_lsm_task_alloc(struct task_struct *task, u64 clone_flags)
{
	struct cl_task_sec *child_sec = cl_task(task);
	struct cl_task_sec *cur_sec = cl_task(current);

	child_sec->birth_tsc = cl_rdtscp_fenced();
	if (cur_sec->inherit_flags & CL_FLAG_INHERIT_CHILDREN) {
		child_sec->inherit_flags = cur_sec->inherit_flags;
		child_sec->inherit_window = cur_sec->inherit_window;
	} else {
		child_sec->inherit_flags = 0;
		child_sec->inherit_window = 0;
	}
	return 0;
}

static void cl_lsm_task_free(struct task_struct *task)
{
	struct cl_task_sec *sec = cl_task(task);

	memzero_explicit(sec, sizeof(*sec));
}

static void cl_lsm_bprm_committing_creds(const struct linux_binprm *bprm)
{
	struct cl_task_sec *sec = cl_task(current);
	u32 flags = 0;
	u32 win = cl_param_window_pages;

	if (sec->inherit_flags & CL_FLAG_ACTIVE) {
		flags = sec->inherit_flags;
		if (sec->inherit_window)
			win = sec->inherit_window;
	} else if (cl_param_mode == 1 && current->pid > 1) {
		flags = CL_FLAG_ACTIVE | CL_FLAG_SEAL_ON_SCHED |
			CL_FLAG_STRICT_NO_PTRACE | CL_FLAG_NO_COREDUMP |
			CL_FLAG_INHERIT_CHILDREN | CL_FLAG_ENCRYPT_CODE;
	}

	if (flags && current->mm) {
		cl_mm_ensure_ctx(current->mm, flags, win);
		if (flags & CL_FLAG_NO_COREDUMP)
			task_exec_state_set_dumpable(TASK_DUMPABLE_OFF);
	}
}

static int cl_lsm_ptrace_access_check(struct task_struct *child, unsigned int mode)
{
	if (cl_task_is_blackbox(child)) {
		const struct cl_mm_ctx *ctx = READ_ONCE(child->mm->cyclelock_mm);

		if (ctx && (READ_ONCE(ctx->flags) & CL_FLAG_STRICT_NO_PTRACE))
			return -EPERM;
	}
	return 0;
}

static int cl_lsm_ptrace_traceme(struct task_struct *parent)
{
	if (cl_task_is_blackbox(current)) {
		const struct cl_mm_ctx *ctx = READ_ONCE(current->mm->cyclelock_mm);

		if (ctx && (READ_ONCE(ctx->flags) & CL_FLAG_STRICT_NO_PTRACE))
			return -EPERM;
	}
	return 0;
}

static int cl_lsm_locked_down(enum lockdown_reason what)
{
	if (!cl_param_lockdown)
		return 0;

	switch (what) {
	case LOCKDOWN_DEV_MEM:
	case LOCKDOWN_KCORE:
	case LOCKDOWN_KPROBES:
	case LOCKDOWN_BPF_READ_KERNEL:
	case LOCKDOWN_HIBERNATION:
	case LOCKDOWN_PCI_ACCESS:
		return -EPERM;
	default:
		return 0;
	}
}

static const struct lsm_id cyclelock_lsmid = {
	.name = "cyclelock",
	.id = LSM_ID_CYCLELOCK,
};

static struct security_hook_list cyclelock_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(task_alloc, cl_lsm_task_alloc),
	LSM_HOOK_INIT(task_free, cl_lsm_task_free),
	LSM_HOOK_INIT(bprm_committing_creds, cl_lsm_bprm_committing_creds),
	LSM_HOOK_INIT(ptrace_access_check, cl_lsm_ptrace_access_check),
	LSM_HOOK_INIT(ptrace_traceme, cl_lsm_ptrace_traceme),
	LSM_HOOK_INIT(locked_down, cl_lsm_locked_down),
};

/* ---------------- /dev/cyclelock IOCTL Interface ---------------- */

static void cl_fill_status(struct cyclelock_status_info *st)
{
	struct cl_mm_ctx *mctx = current->mm ? READ_ONCE(current->mm->cyclelock_mm) : NULL;
	u64 syscalls = 0, scheds = 0, kstack = 0;

	memset(st, 0, sizeof(*st));
	cl_exec_get_totals(&syscalls, &scheds, &kstack);

	st->api_version = CL_API_VERSION;
	st->sp800_90b_ok = cl_silicon.sp800_90b_ok;
	st->golay_ok = cl_silicon.golay_ok;
	st->kat_ok = cl_silicon.kat_ok;
	st->avx2_active = cl_silicon.avx2_active;
	st->hw_sme_active = cl_silicon.hw_sme_active;
	st->rdpru_active = cl_silicon.rdpru_active;
	st->global_mode = (u32)cl_param_mode;
	st->lockdown_active = (u32)cl_param_lockdown;
	st->rct_max = cl_silicon.rct_max;
	st->apt_max = cl_silicon.apt_max;
	st->stuck_cnt = cl_silicon.stuck_cnt;
	st->global_epoch = READ_ONCE(cl_silicon.epoch);
	st->rdrand_tsc_p50 = cl_silicon.rdrand_tsc_p50;
	st->rdseed_tsc_p50 = cl_silicon.rdseed_tsc_p50;
	st->crng_feeds = READ_ONCE(cl_silicon.crng_feeds);
	st->syscall_steps = syscalls;
	st->sched_steps = scheds;
	st->kstack_draws = kstack;
	st->total_pages_sealed = (u64)atomic64_read(&cl_stat_pages_sealed);
	st->total_code_pages_sealed = (u64)atomic64_read(&cl_stat_code_pages_sealed);
	st->total_pages_decrypted = (u64)atomic64_read(&cl_stat_pages_decrypted);
	st->total_tamper_kills = (u64)atomic64_read(&cl_stat_tamper_kills);
	st->active_blackbox_mms = (u64)atomic64_read(&cl_stat_active_mms);

	if (mctx) {
		st->proc_flags = READ_ONCE(mctx->flags);
		st->proc_window_pages = mctx->window_pages;
		st->proc_epoch = READ_ONCE(mctx->epoch);
		st->proc_sealed_pages = (u64)atomic64_read(&mctx->sealed_pages);
		st->proc_gen_ctr = (u64)atomic64_read(&mctx->page_gen_ctr);
		st->proc_total_encrypts = (u64)atomic64_read(&mctx->total_encrypts);
		st->proc_total_decrypts = (u64)atomic64_read(&mctx->total_decrypts);
	}
}

static long cl_dev_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case CYCLELOCK_IOC_ENROLL_SELF: {
		struct cyclelock_enroll_req req;
		struct cl_mm_ctx *ctx;
		struct cl_task_sec *sec = cl_task(current);

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (!current->mm)
			return -EINVAL;
		req.flags |= CL_FLAG_ACTIVE;
		ctx = cl_mm_ensure_ctx(current->mm, req.flags, req.window_pages);
		if (!ctx)
			return -ENOMEM;
		if (req.flags & CL_FLAG_NO_COREDUMP)
			task_exec_state_set_dumpable(TASK_DUMPABLE_OFF);
		if (req.flags & CL_FLAG_INHERIT_CHILDREN) {
			sec->inherit_flags = req.flags;
			sec->inherit_window = ctx->window_pages;
		}
		req.out_epoch = ctx->epoch;
		req.out_pid = (u64)current->pid;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case CYCLELOCK_IOC_SEAL_NOW: {
		struct cyclelock_seal_req req;
		struct cl_mm_ctx *ctx;
		u64 t0, sealed = 0, skipped = 0;
		int err;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (!current->mm)
			return -EINVAL;
		ctx = READ_ONCE(current->mm->cyclelock_mm);
		if (!ctx)
			return -EINVAL;
		t0 = cl_rdtscp_fenced();
		err = cl_mm_seal_range(current->mm, (unsigned long)req.addr,
				       (unsigned long)req.len, &sealed, &skipped);
		req.tsc_cycles = cl_rdtscp_fenced() - t0;
		req.pages_sealed = sealed;
		req.pages_skipped = skipped;
		req.proc_epoch = READ_ONCE(ctx->epoch);
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return err;
	}
	case CYCLELOCK_IOC_ROTATE_EPOCH: {
		struct cyclelock_rotate_resp resp;
		int err;

		if (!current->mm)
			return -EINVAL;
		memset(&resp, 0, sizeof(resp));
		err = cl_mm_rotate_epoch(current->mm, &resp);
		if (err)
			return err;
		if (copy_to_user(uarg, &resp, sizeof(resp)))
			return -EFAULT;
		return 0;
	}
	case CYCLELOCK_IOC_STATUS: {
		struct cyclelock_status_info st;

		cl_fill_status(&st);
		if (copy_to_user(uarg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case CYCLELOCK_IOC_AUDIT_PAGE: {
		struct cyclelock_audit_page_req req;
		int err;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (!current->mm)
			return -EINVAL;
		err = cl_mm_audit_page(current->mm, &req);
		if (err)
			return err;
		if (copy_to_user(uarg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case CYCLELOCK_IOC_INJECT_BITFLIP: {
		struct cyclelock_bitflip_req req;

		if (copy_from_user(&req, uarg, sizeof(req)))
			return -EFAULT;
		if (!current->mm)
			return -EINVAL;
		return cl_mm_inject_bitflip(current->mm, &req);
	}
	case CYCLELOCK_IOC_ALU_SELFCHECK: {
		struct cyclelock_alu_check_resp resp;

		memset(&resp, 0, sizeof(resp));
		cl_exec_alu_selfcheck(&resp);
		if (copy_to_user(uarg, &resp, sizeof(resp)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations cl_dev_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = cl_dev_ioctl,
	.llseek = noop_llseek,
};

static struct miscdevice cl_misc_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "cyclelock",
	.fops = &cl_dev_fops,
	.mode = 0666,
};

/* ---------------- /sys/kernel/security/cyclelock/status ---------------- */

static int cl_secfs_status_show(struct seq_file *m, void *v)
{
	struct cyclelock_status_info st;

	cl_fill_status(&st);
	seq_printf(m, "cyclelock_api: %u\n", st.api_version);
	seq_printf(m, "crypto_cipher: ChaCha20-Poly1305+SHA3-512 (zero_aes=1)\n");
	seq_printf(m, "kat_selftest: %s\n", st.kat_ok ? "PASS" : "FAIL");
	seq_printf(m, "golay24_selftest: %s\n", st.golay_ok ? "PASS" : "FAIL");
	seq_printf(m, "sp800_90b_gate: %s (rct_max=%u apt_max=%u stuck=%u)\n",
		   st.sp800_90b_ok ? "PASS" : "WARN", st.rct_max, st.apt_max, st.stuck_cnt);
	seq_printf(m, "silicon_timing: rdrand_p50=%llu rdseed_p50=%llu rdpru=%u\n",
		   st.rdrand_tsc_p50, st.rdseed_tsc_p50, st.rdpru_active);
	seq_printf(m, "acceleration: avx2=%u hw_sme=%u\n",
		   st.avx2_active, st.hw_sme_active);
	seq_printf(m, "policy: mode=%s lockdown=%u reseed_ms=%d window_pages=%d\n",
		   st.global_mode ? "all" : "optin", st.lockdown_active,
		   cl_param_reseed_ms, cl_param_window_pages);
	seq_printf(m, "ratchet: global_epoch=%llu crng_feeds=%llu\n",
		   st.global_epoch, st.crng_feeds);
	seq_printf(m, "execution: syscall_steps=%llu sched_steps=%llu kstack_draws=%llu\n",
		   st.syscall_steps, st.sched_steps, st.kstack_draws);
	seq_printf(m, "memory: active_blackbox_mms=%llu pages_sealed=%llu code_pages_sealed=%llu pages_decrypted=%llu tamper_kills=%llu\n",
		   st.active_blackbox_mms, st.total_pages_sealed,
		   st.total_code_pages_sealed,
		   st.total_pages_decrypted, st.total_tamper_kills);
	return 0;
}

static int cl_secfs_status_open(struct inode *inode, struct file *file)
{
	return single_open(file, cl_secfs_status_show, NULL);
}

static const struct file_operations cl_secfs_status_fops = {
	.open = cl_secfs_status_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

static int __init cyclelock_lsm_init(void)
{
	int err;

	err = cl_silicon_init();
	if (err)
		pr_err("cyclelock: crypto/golay boot self-test failed (%d)\n", err);

	cl_exec_init_all_cpus();
	security_add_hooks(cyclelock_hooks, ARRAY_SIZE(cyclelock_hooks),
			   &cyclelock_lsmid);

	pr_info("cyclelock: ARAKM v2 + CycleLock LSM active (kat=%u golay=%u sp800_90b=%u avx2=%u hw_sme=%u rdpru=%u mode=%s)\n",
		cl_silicon.kat_ok, cl_silicon.golay_ok, cl_silicon.sp800_90b_ok,
		cl_silicon.avx2_active, cl_silicon.hw_sme_active,
		cl_silicon.rdpru_active, cl_param_mode ? "all" : "optin");
	return 0;
}

static int __init cyclelock_late_init(void)
{
	struct dentry *dir;
	int err;

	err = cl_mm_subsystem_init();
	if (err)
		pr_err("cyclelock: failed to allocate seal workqueue (%d)\n", err);

	err = misc_register(&cl_misc_dev);
	if (err)
		pr_err("cyclelock: failed to register /dev/cyclelock (%d)\n", err);

	dir = securityfs_create_dir("cyclelock", NULL);
	if (!IS_ERR(dir))
		securityfs_create_file("status", 0444, dir, NULL, &cl_secfs_status_fops);

	cl_silicon_start_reseed_worker();
	return 0;
}
late_initcall(cyclelock_late_init);

DEFINE_LSM(cyclelock) = {
	.id = &cyclelock_lsmid,
	.order = LSM_ORDER_MUTABLE,
	.blobs = &cl_blob_sizes,
	.init = cyclelock_lsm_init,
};
