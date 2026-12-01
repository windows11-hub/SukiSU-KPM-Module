/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone KPM loader -- supercall edition.
 *
 * Loader core ported from SukiSU-KPM-Module kernel/kpm (GPL-2.0-or-later,
 * Copyright (C) 2025 Liankong <xhsw.new@outlook.com>), a KernelPatch port.
 *
 * Why supercall instead of /dev or module params
 * ----------------------------------------------
 *   module params : one shot at insmod time, no way to add a second KPM
 *   /dev node     : needs a pushed userspace binary just to talk to it,
 *                   and grabs a device minor
 *   supercall     : any process that already has root triggers it through a
 *                   normal syscall, then gets an fd it can ioctl. No extra
 *                   binary, no device node, no minor to fight over.
 *
 * Mechanism (same trick as SukiSU):
 *   1. a kprobe on reboot(2) inspects the first two arguments
 *   2. if they equal the magic pair, an anonymous inode file is queued onto
 *      the CALLING task via task_work, so the fd lands in the caller
 *   3. the caller ioctls that fd; each ioctl is one struct kpm_cmd
 *
 * Access policy: root or CAP_SYS_BOOT, nothing else.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/anon_inodes.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/ioctl.h>
#include <linux/mutex.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/task_work.h>
#include <linux/sched.h>
#include <linux/capability.h>
#include <linux/cred.h>

#include "kpm.h"
#include "kploader.h"
#include "compact.h"
#include "symbol_resolver.h"

MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);

/* ---------------- supercall trigger ---------------- */

#define KSU_INSTALL_MAGIC1 0xDEADBEEFu
#define KSU_INSTALL_MAGIC2 0xCAFEBABEu

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
#define KPM_REBOOT_SYMBOL "__arm64_sys_reboot"
#else
#define KPM_REBOOT_SYMBOL "sys_reboot"
#endif

#ifdef CONFIG_ARM64
#define KPM_PARM1(r) ((r)->regs[0])
#define KPM_PARM2(r) ((r)->regs[1])
#define KPM_PARM4(r) ((r)->regs[3])
#else
#define KPM_PARM1(r) ((r)->di)
#define KPM_PARM2(r) ((r)->si)
#define KPM_PARM4(r) ((r)->cx)
#endif

/* ---------------- control ABI ---------------- */

#define KPM_CMD_LOAD     1
#define KPM_CMD_UNLOAD   2
#define KPM_CMD_NUM      3
#define KPM_CMD_LIST     4
#define KPM_CMD_INFO     5
#define KPM_CMD_CONTROL  6
#define KPM_CMD_VERSION  7

struct kpm_cmd {
    __aligned_u64 __user control_code;
    __aligned_u64 __user arg1;
    __aligned_u64 __user arg2;
    __aligned_u64 __user result_code;
};

/* 'P' rather than the manager's 'K' so a resident manager never sees it. */
#define KPM_IOCTL _IOWR('P', 1, struct kpm_cmd)

#define KPM_NAME_MAX 256
#define KPM_ARGS_MAX 1024
#define KPM_LIST_MAX 1024
#define KPM_INFO_MAX 256

static DEFINE_MUTEX(kpm_lock);
extern int kpm_kpver;

/* ---------------- access ---------------- */

static bool kpm_allowed(void)
{
    return capable(CAP_SYS_BOOT) || uid_eq(current_euid(), GLOBAL_ROOT_UID);
}

/* ---------------- helpers ---------------- */

static long kpm_get_user_string(const void __user *uarg, char *dst, size_t cap)
{
    long n;

    if (!uarg || !cap)
        return -EINVAL;

    n = strncpy_from_user(dst, (const char __user *)uarg, cap);
    if (n < 0)
        return n;
    if (n == 0)
        return -EINVAL;

    dst[cap - 1] = 0;
    return n;
}

static int kpm_do_load(const void __user *u_path, const void __user *u_args, int *out)
{
    char path[KPM_NAME_MAX];
    char args[KPM_ARGS_MAX];
    long rc;

    rc = kpm_get_user_string(u_path, path, sizeof(path));
    if (rc < 0)
        return (int)rc;

    args[0] = 0;
    if (u_args) {
        rc = kpm_get_user_string(u_args, args, sizeof(args));
        if (rc < 0)
            return (int)rc;
    }

    mutex_lock(&kpm_lock);
    rc = kpm_load_module_path(path, args, NULL);
    mutex_unlock(&kpm_lock);

    pr_info("kpm: load '%s' args='%s' -> %ld\n", path, args, rc);
    if (out)
        *out = (int)rc;
    return 0;
}

static int kpm_do_unload(const void __user *u_name, int *out)
{
    char name[KPM_NAME_MAX];
    long rc;

    rc = kpm_get_user_string(u_name, name, sizeof(name));
    if (rc < 0)
        return (int)rc;

    mutex_lock(&kpm_lock);
    rc = kpm_unload_module(name, NULL);
    mutex_unlock(&kpm_lock);

    pr_info("kpm: unload '%s' -> %ld\n", name, rc);
    if (out)
        *out = (int)rc;
    return 0;
}

static int kpm_do_list(void __user *u_buf, unsigned long cap, int *out)
{
    char *names;
    int len, rc;

    if (!u_buf || cap == 0 || cap > KPM_LIST_MAX)
        return -EINVAL;

    names = kzalloc(KPM_LIST_MAX, GFP_KERNEL);
    if (!names)
        return -ENOMEM;

    mutex_lock(&kpm_lock);
    len = kpm_list_modules(names, KPM_LIST_MAX);
    mutex_unlock(&kpm_lock);

    if (len < 0) {
        rc = len;
        goto out_free;
    }
    if ((unsigned long)len > cap)
        len = (int)cap;
    if (copy_to_user(u_buf, names, len)) {
        rc = -EFAULT;
        goto out_free;
    }
    if (out)
        *out = len;
    rc = 0;
out_free:
    kfree(names);
    return rc;
}

static int kpm_do_info(const void __user *u_name, void __user *u_buf,
                       unsigned long cap, int *out)
{
    char name[KPM_NAME_MAX];
    char info[KPM_INFO_MAX];
    long rc;
    int len;

    rc = kpm_get_user_string(u_name, name, sizeof(name));
    if (rc < 0)
        return (int)rc;
    if (!u_buf || cap == 0 || cap > KPM_INFO_MAX)
        return -EINVAL;

    memset(info, 0, sizeof(info));
    mutex_lock(&kpm_lock);
    len = kpm_get_module_info(name, info, sizeof(info));
    mutex_unlock(&kpm_lock);

    if (len < 0)
        return len;
    if ((unsigned long)len > cap)
        len = (int)cap;
    if (copy_to_user(u_buf, info, len))
        return -EFAULT;
    if (out)
        *out = len;
    return 0;
}

static int kpm_do_control(const void __user *u_name, const void __user *u_ctl, int *out)
{
    char name[KPM_NAME_MAX];
    char ctl[KPM_ARGS_MAX];
    long rc;

    rc = kpm_get_user_string(u_name, name, sizeof(name));
    if (rc < 0)
        return (int)rc;

    ctl[0] = 0;
    if (u_ctl) {
        rc = kpm_get_user_string(u_ctl, ctl, sizeof(ctl));
        if (rc < 0)
            return (int)rc;
    }

    mutex_lock(&kpm_lock);
    rc = kpm_module_control0(name, ctl, NULL, 0);
    mutex_unlock(&kpm_lock);

    if (out)
        *out = (int)rc;
    return 0;
}

static int kpm_do_version(void __user *u_buf, unsigned long cap, int *out)
{
    char buf[KPM_INFO_MAX];
    int len;

    if (!u_buf || cap == 0)
        return -EINVAL;

    memset(buf, 0, sizeof(buf));
    scnprintf(buf, sizeof(buf), "kpm_standalone kpver=%d", kpm_kpver);

    len = strlen(buf) + 1;
    if ((unsigned long)len > cap)
        len = (int)cap;
    if (copy_to_user(u_buf, buf, len))
        return -EFAULT;
    if (out)
        *out = len;
    return 0;
}

/* ---------------- dispatch ---------------- */

static long kpm_dispatch(struct kpm_cmd __user *ucmd)
{
    struct kpm_cmd cmd;
    unsigned long code;
    int result = 0;
    int rc = 0;

    if (!kpm_allowed())
        return -EPERM;
    if (copy_from_user(&cmd, ucmd, sizeof(cmd)))
        return -EFAULT;
    if (!cmd.control_code)
        return -EINVAL;
    if (get_user(code, (unsigned long __user *)cmd.control_code))
        return -EFAULT;

    switch (code) {
    case KPM_CMD_LOAD:
        rc = kpm_do_load((const void __user *)cmd.arg1,
                         (const void __user *)cmd.arg2, &result);
        break;
    case KPM_CMD_UNLOAD:
        rc = kpm_do_unload((const void __user *)cmd.arg1, &result);
        break;
    case KPM_CMD_NUM:
        mutex_lock(&kpm_lock);
        result = kpm_get_module_nums();
        mutex_unlock(&kpm_lock);
        rc = 0;
        break;
    case KPM_CMD_LIST:
        rc = kpm_do_list((void __user *)cmd.arg1,
                         (unsigned long)cmd.arg2, &result);
        break;
    case KPM_CMD_INFO:
        rc = kpm_do_info((const void __user *)cmd.arg1,
                         (void __user *)cmd.arg2, KPM_INFO_MAX, &result);
        break;
    case KPM_CMD_CONTROL:
        rc = kpm_do_control((const void __user *)cmd.arg1,
                            (const void __user *)cmd.arg2, &result);
        break;
    case KPM_CMD_VERSION:
        rc = kpm_do_version((void __user *)cmd.arg1,
                            (unsigned long)cmd.arg2, &result);
        break;
    default:
        return -EINVAL;
    }

    if (rc) {
        result = rc;
        pr_err("kpm: cmd %lu transport error %d\n", code, rc);
    }
    if (cmd.result_code && put_user(result, (int __user *)cmd.result_code))
        return -EFAULT;
    return 0;
}

static long kpm_fd_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    if (cmd != KPM_IOCTL)
        return -ENOTTY;
    return kpm_dispatch((struct kpm_cmd __user *)arg);
}

static ssize_t kpm_fd_read(struct file *file, char __user *buf,
                           size_t count, loff_t *ppos)
{
    char tmp[64];
    int len;

    if (*ppos > 0)
        return 0;
    if (!kpm_allowed())
        return -EPERM;

    mutex_lock(&kpm_lock);
    len = scnprintf(tmp, sizeof(tmp), "%d\n", kpm_get_module_nums());
    mutex_unlock(&kpm_lock);

    if ((size_t)len > count)
        len = (int)count;
    if (copy_to_user(buf, tmp, len))
        return -EFAULT;
    *ppos += len;
    return len;
}

static const struct file_operations kpm_fops = {
    .owner          = THIS_MODULE,
    .read           = kpm_fd_read,
    .unlocked_ioctl = kpm_fd_ioctl,
    .compat_ioctl   = kpm_fd_ioctl,
    .llseek         = noop_llseek,
};

/* ---------------- fd install via task_work ---------------- */

struct kpm_install_tw {
    struct callback_head cb;
    int __user *outp;
};

static int kpm_install_fd(void)
{
    struct file *filp;
    int fd;

    fd = get_unused_fd_flags(O_CLOEXEC);
    if (fd < 0)
        return fd;

    filp = anon_inode_getfile("[kpm_standalone]", &kpm_fops, NULL,
                              O_RDWR | O_CLOEXEC);
    if (IS_ERR(filp)) {
        put_unused_fd(fd);
        return PTR_ERR(filp);
    }
    fd_install(fd, filp);
    return fd;
}

static void kpm_install_tw_func(struct callback_head *cb)
{
    struct kpm_install_tw *tw = container_of(cb, struct kpm_install_tw, cb);
    int fd = kpm_install_fd();

    if (fd >= 0) {
        if (copy_to_user(tw->outp, &fd, sizeof(fd))) {
            ksys_close(fd);
            pr_err("kpm: install fd reply failed\n");
        } else {
            pr_info("kpm: installed fd %d for pid %d\n", fd, current->pid);
        }
    } else {
        pr_err("kpm: install fd failed: %d\n", fd);
    }
    kfree(tw);
}

static int kpm_reboot_pre(struct kprobe *p, struct pt_regs *regs)
{
    int magic1 = (int)KPM_PARM1(regs);
    int magic2 = (int)KPM_PARM2(regs);

    if (magic1 == (int)KSU_INSTALL_MAGIC1 && magic2 == (int)KSU_INSTALL_MAGIC2) {
        struct kpm_install_tw *tw;
        unsigned long arg4 = (unsigned long)KPM_PARM4(regs);

        tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (!tw)
            return 0;

        tw->outp = (int __user *)arg4;
        tw->cb.func = kpm_install_tw_func;

        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            kfree(tw);
            pr_warn("kpm: task_work_add failed\n");
        }
    }
    return 0;
}

static struct kprobe kpm_reboot_kp = {
    .symbol_name = KPM_REBOOT_SYMBOL,
    .pre_handler = kpm_reboot_pre,
};

/* ---------------- lifecycle ---------------- */

static char *kpm_path;
static char *kpm_args;
static bool kpm_autoload = true;

module_param(kpm_path, charp, 0444);
MODULE_PARM_DESC(kpm_path, "Optional .kpm to load during module init");
module_param(kpm_args, charp, 0444);
MODULE_PARM_DESC(kpm_args, "Argument string for that init-time load");
module_param(kpm_autoload, bool, 0444);
MODULE_PARM_DESC(kpm_autoload, "Load kpm_path during module init (default 1)");

static int __init kpm_standalone_init(void)
{
    long ret;
    int rc;

    ksu_init_symbol_resolver();
    if (!find_kernel_symbol_exact("kallsyms_lookup_name")) {
        pr_err("kpm: kallsyms_lookup_name unavailable\n");
        return -ENOENT;
    }

    rc = register_kprobe(&kpm_reboot_kp);
    if (rc) {
        pr_err("kpm: register_kprobe(%s) failed: %d\n", KPM_REBOOT_SYMBOL, rc);
        return rc;
    }

    pr_info("kpm: supercall armed (kpver=%d ioctl=0x%08lx magic=0x%x/0x%x)\n",
            kpm_kpver, (unsigned long)KPM_IOCTL,
            KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2);

    if (!kpm_autoload || !kpm_path || !*kpm_path) {
        pr_info("kpm: no kpm_path at insmod; use supercall\n");
        return 0;
    }

    mutex_lock(&kpm_lock);
    ret = kpm_load_module_path(kpm_path, kpm_args ? kpm_args : "", NULL);
    mutex_unlock(&kpm_lock);

    if (ret)
        pr_err("kpm: init-time load '%s' failed: %ld\n", kpm_path, ret);
    else
        pr_info("kpm: loaded '%s' args='%s'\n", kpm_path,
                kpm_args ? kpm_args : "");
    return 0;
}

static void __exit kpm_standalone_exit(void)
{
    int n;

    unregister_kprobe(&kpm_reboot_kp);

    mutex_lock(&kpm_lock);
    n = kpm_get_module_nums();
    if (n > 0) {
        char *names = kzalloc(KPM_LIST_MAX, GFP_KERNEL);
        if (names) {
            int len = kpm_list_modules(names, KPM_LIST_MAX);
            if (len > 0) {
                char *p = names;
                while (*p && p < names + KPM_LIST_MAX) {
                    int r = kpm_unload_module(p, NULL);
                    pr_info("kpm: unload '%s' -> %d\n", p, r);
                    p += strlen(p) + 1;
                }
            }
            kfree(names);
        }
    }
    mutex_unlock(&kpm_lock);
    pr_info("kpm: supercall loader unloaded\n");
}

module_init(kpm_standalone_init);
module_exit(kpm_standalone_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Standalone KernelPatch KPM loader driven by supercall");
MODULE_AUTHOR("ported from SukiSU-KPM-Module / KernelPatch");
