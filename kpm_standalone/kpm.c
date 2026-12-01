/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone KPM loader -- module entry.
 *
 * Derived from SukiSU-KPM-Module kernel/kpm/kpm.c (GPL-2.0-or-later,
 * Copyright (C) 2025 Liankong <xhsw.new@outlook.com>), itself a port of
 * KernelPatch's KPM format.
 *
 * Why this file exists
 * --------------------
 * The original ships the KPM loader *inside* kernelsu.ko, so it can only run
 * when that exact manager module is loaded. Two consequences make that
 * unusable on a device that already runs another root manager:
 *
 *   1. The KSU manager exports a fixed symbol set; a second kernelsu.ko
 *      collides on it and insmod fails with duplicate symbols.
 *   2. The manager module owns the /dev ioctl node, so there is exactly one
 *      instance and no way to attach a second KPM front end.
 *
 * This module keeps the loader and drops the manager: it exports nothing,
 * registers no device, and takes the module to load as its own parameter.
 * Load it after the manager is already resident; it does not touch the
 * manager's state and the manager does not need to know it exists.
 *
 * Loading a KPM:
 *   insmod kpm_standalone.ko kpm_path=/data/local/tmp/hello.kpm kpm_args=FINAL
 *
 * Unloading:  rmmod kpm_standalone
 *   Every KPM this module loaded is unloaded first (kpm_unload_all), because
 *   a KPM's code lives in module memory owned by this module; letting the
 *   loader go first would leave those pages unreachable.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/version.h>

#include "kpm.h"
#include "kploader.h"
#include "compact.h"
#include "symbol_resolver.h"

#define KPM_ARGS_LEN 1024

static char *kpm_path;
static char *kpm_args;
static bool kpm_autoload = true;

module_param(kpm_path, charp, 0444);
MODULE_PARM_DESC(kpm_path, "Absolute path of the .kpm file to load on module init");
module_param(kpm_args, charp, 0444);
MODULE_PARM_DESC(kpm_args, "Argument string passed to the KPM init callback");
module_param(kpm_autoload, bool, 0444);
MODULE_PARM_DESC(kpm_autoload, "Load kpm_path during module init (default 1)");

/*
 * kpver lives in compact.c's symbol table (that is the entry a KPM resolves
 * "kpver" against); only its value is printed here.
 */
extern int kpm_kpver;

static int __init kpm_standalone_init(void)
{
    long ret;

    ksu_init_symbol_resolver();

    if (!find_kernel_symbol_exact("kallsyms_lookup_name")) {
        pr_err("kpm: kallsyms_lookup_name unavailable; refusing to run\n");
        return -ENOENT;
    }

    pr_info("kpm: standalone loader ready (kpver=%d)\n", kpm_kpver);

    if (!kpm_autoload || !kpm_path || !*kpm_path) {
        pr_info("kpm: no kpm_path given; module stays resident, nothing loaded\n");
        return 0;
    }

    ret = kpm_load_module_path(kpm_path, kpm_args ? kpm_args : "", NULL);
    if (ret) {
        pr_err("kpm: load '%s' failed: %ld\n", kpm_path, ret);
        return (int)ret;
    }

    pr_info("kpm: loaded '%s' args='%s'\n", kpm_path,
            kpm_args ? kpm_args : "");
    return 0;
}

static void __exit kpm_standalone_exit(void)
{
    int n = kpm_get_module_nums();

    /*
     * Unload resident KPMs before the loader goes away. Their text and data
     * live in memory this module allocated; after rmmod those pages would be
     * leaked and any hook they installed would still point into them.
     */
    if (n > 0) {
        char names[1024];
        int len;

        len = kpm_list_modules(names, sizeof(names));
        if (len > 0) {
            char *p = names;

            while (*p && p < names + sizeof(names)) {
                int r = kpm_unload_module(p, NULL);

                pr_info("kpm: unload '%s' -> %d\n", p, r);
                p += strlen(p) + 1;
            }
        }
    }

    pr_info("kpm: standalone loader unloaded\n");
}

module_init(kpm_standalone_init);
module_exit(kpm_standalone_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Standalone KernelPatch KPM loader (manager-independent)");
MODULE_AUTHOR("ported from SukiSU-KPM-Module / KernelPatch");
