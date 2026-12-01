/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone KPM loader -- full version with a /dev control node.
 *
 * Derived from SukiSU-KPM-Module kernel/kpm/kpm.c (GPL-2.0-or-later,
 * Copyright (C) 2025 Liankong <xhsw.new@outlook.com>), itself a port of
 * KernelPatch's KPM format.
 *
 * The original ships this loader inside kernelsu.ko, so it can only run when
 * that exact manager module is resident, and it owns the manager's /dev ioctl
 * node. Two consequences made it unusable next to MapleSU:
 *
 *   1. A second kernelsu.ko collides on the manager's exported symbols.
 *   2. There is exactly one manager ioctl node, so no second KPM front end.
 *
 * This module keeps the loader and drops the manager: it exports nothing the
 * manager owns and registers its OWN char device at /dev/kpm_standalone with a
 * DIFFERENT ioctl number, so it sits next to a resident manager without
 * fighting over a device minor.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/ioctl.h>
#include <linux/mutex.h>

#include "kpm.h"
#include "kploader.h"
#include "compact.h"
#include "symbol_resolver.h"

/*
 * filp_open()/kernel_read() (used by kpm_load_module_path) live in the
 * VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver namespace on GKI.
 * Without this import modpost fails with "uses symbol ... but does not import
 * it", and a namespace-enforcing kernel would refuse to load the module.
 */
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);

/* ---------------------------------------------------------------------- */
/* Control ABI                                                            */
/* ---------------------------------------------------------------------- */

/*
 * Command codes keep the SukiSU KPM numbering so an existing userspace helper
 * talks to this node unchanged; only the ioctl NUMERIC differs, which is what
 * keeps us off the manager's minor.
 */
#define KPM_CMD_LOAD     1   /* arg1 = path, arg2 = args string           */
#define KPM_CMD_UNLOAD   2   /* arg1 = module name                         */
#define KPM_CMD_NUM      3   /* count returned in result                   */
#define KPM_CMD_LIST     4   /* arg1 = user buffer, arg2 = length          */
#define KPM_CMD_INFO     5   /* arg1 = name, arg2 = out buffer             */
#define KPM_CMD_CONTROL  6   /* arg1 = name, arg2 = ctl args               */
#define KPM_CMD_VERSION  7   /* arg1 = buffer, arg2 = length               */

struct kpm_cmd {
    __aligned_u64 __user control_code;
    __aligned_u64 __user arg1;
    __aligned_u64 __user arg2;
    __aligned_u64 __user result_code;
};

/*
 * 'P' instead of the manager's 'K': _IOWR('P', 1, struct kpm_cmd). A
 * different type letter means the manager's ioctl handler never sees this
 * command even if both nodes were somehow the same file.
 */
#define KPM_IOCTL _IOWR('P', 1, struct kpm_cmd)

#define KPM_NAME_MAX 256
#define KPM_ARGS_MAX 1024
#define KPM_LIST_MAX 1024
#define KPM_INFO_MAX 256

/* ---------------------------------------------------------------------- */
/* Device state                                                           */
/* ---------------------------------------------------------------------- */

static dev_t kpm_devno;
static struct cdev kpm_cdev;
static struct class *kpm_class;
static struct device *kpm_device;

/* Serialises LOAD/UNLOAD/CONTROL and the list walks. */
static DEFINE_MUTEX(kpm_lock);

static char *kpm_path;
static char *kpm_args;
static bool kpm_autoload = true;

module_param(kpm_path, charp, 0444);
MODULE_PARM_DESC(kpm_path, "Absolute path of the .kpm file to load on module init");
module_param(kpm_args, charp, 0444);
MODULE_PARM_DESC(kpm_args, "Argument string passed to the KPM init callback");
module_param(kpm_autoload, bool, 0444);
MODULE_PARM_DESC(kpm_autoload, "Load kpm_path during module init (default 1)");

extern int kpm_kpver;

/* ---------------------------------------------------------------------- */
/* Helpers                                                                */
/* ---------------------------------------------------------------------- */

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

/* ---------------------------------------------------------------------- */
/* Dispatch                                                               */
/* ---------------------------------------------------------------------- */

static long kpm_dispatch(struct kpm_cmd __user *ucmd)
{
    struct kpm_cmd cmd;
    unsigned long code;
    int result = 0;
    int rc = 0;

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

static long kpm_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    if (cmd != KPM_IOCTL)
        return -ENOTTY;
    return kpm_dispatch((struct kpm_cmd __user *)arg);
}

static ssize_t kpm_dev_read(struct file *file, char __user *buf,
                            size_t count, loff_t *ppos)
{
    char tmp[64];
    int len;

    if (*ppos > 0)
        return 0;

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

static int kpm_dev_open(struct inode *inode, struct file *file) { return 0; }
static int kpm_dev_release(struct inode *inode, struct file *file) { return 0; }

static const struct file_operations kpm_fops = {
    .owner          = THIS_MODULE,
    .open           = kpm_dev_open,
    .release        = kpm_dev_release,
    .read           = kpm_dev_read,
    .unlocked_ioctl = kpm_dev_ioctl,
    .compat_ioctl   = kpm_dev_ioctl,
    .llseek         = noop_llseek,
};

/* ---------------------------------------------------------------------- */
/* Lifecycle                                                              */
/* ---------------------------------------------------------------------- */

static int __init kpm_standalone_init(void)
{
    long ret;
    int rc;

    ksu_init_symbol_resolver();

    if (!find_kernel_symbol_exact("kallsyms_lookup_name")) {
        pr_err("kpm: kallsyms_lookup_name unavailable; refusing to run\n");
        return -ENOENT;
    }

    rc = alloc_chrdev_region(&kpm_devno, 0, 1, "kpm_standalone");
    if (rc) {
        pr_err("kpm: alloc_chrdev_region failed: %d\n", rc);
        return rc;
    }

    cdev_init(&kpm_cdev, &kpm_fops);
    kpm_cdev.owner = THIS_MODULE;

    rc = cdev_add(&kpm_cdev, kpm_devno, 1);
    if (rc) {
        pr_err("kpm: cdev_add failed: %d\n", rc);
        goto err_unregister;
    }

    kpm_class = class_create("kpm_standalone");
    if (IS_ERR(kpm_class)) {
        rc = PTR_ERR(kpm_class);
        kpm_class = NULL;
        goto err_cdev;
    }

    kpm_device = device_create(kpm_class, NULL, kpm_devno, NULL, "kpm_standalone");
    if (IS_ERR(kpm_device)) {
        rc = PTR_ERR(kpm_device);
        kpm_device = NULL;
        goto err_class;
    }

    pr_info("kpm: ready at /dev/kpm_standalone (kpver=%d ioctl=0x%08lx)\n",
            kpm_kpver, (unsigned long)KPM_IOCTL);

    if (!kpm_autoload || !kpm_path || !*kpm_path) {
        pr_info("kpm: no kpm_path given; node ready, nothing loaded\n");
        return 0;
    }

    mutex_lock(&kpm_lock);
    ret = kpm_load_module_path(kpm_path, kpm_args ? kpm_args : "", NULL);
    mutex_unlock(&kpm_lock);

    if (ret)
        pr_err("kpm: init-time load '%s' failed: %ld (node still usable)\n",
               kpm_path, ret);
    else
        pr_info("kpm: loaded '%s' args='%s'\n", kpm_path,
                kpm_args ? kpm_args : "");

    return 0;

err_class:
    class_destroy(kpm_class);
err_cdev:
    cdev_del(&kpm_cdev);
err_unregister:
    unregister_chrdev_region(kpm_devno, 1);
    return rc;
}

static void __exit kpm_standalone_exit(void)
{
    int n;

    if (kpm_device) {
        device_destroy(kpm_class, kpm_devno);
        kpm_device = NULL;
    }
    if (kpm_class) {
        class_destroy(kpm_class);
        kpm_class = NULL;
    }
    cdev_del(&kpm_cdev);
    unregister_chrdev_region(kpm_devno, 1);

    /*
     * Unload resident KPMs after the node is gone (no new load races in) but
     * before this module's text disappears: their code lives in memory we
     * allocated and any hook they installed still points into it.
     */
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

    pr_info("kpm: standalone loader unloaded\n");
}

module_init(kpm_standalone_init);
module_exit(kpm_standalone_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Standalone KernelPatch KPM loader with its own /dev node");
MODULE_AUTHOR("ported from SukiSU-KPM-Module / KernelPatch");
