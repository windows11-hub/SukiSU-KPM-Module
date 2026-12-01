/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone KPM loader: minimal symbol resolver.
 *
 * kallsyms_lookup_name() is not exported to modules on this kernel, so the
 * standalone build resolves it once through kprobe (CONFIG_KPROBES is on for
 * the target kernels) and caches it. Everything else falls back to that.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/string.h>

#include "symbol_resolver.h"

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);

static kallsyms_lookup_name_t kpm_kallsyms_lookup_name;

static int kpm_resolve_kallsyms(void)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    int ret;

    if (kpm_kallsyms_lookup_name)
        return 0;

    ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("kpm: register_kprobe(kallsyms_lookup_name) failed: %d\n", ret);
        return ret;
    }

    kpm_kallsyms_lookup_name = (kallsyms_lookup_name_t)kp.addr;
    unregister_kprobe(&kp);

    if (!kpm_kallsyms_lookup_name) {
        pr_err("kpm: kallsyms_lookup_name resolved to NULL\n");
        return -ENOENT;
    }
    return 0;
}

void ksu_init_symbol_resolver(void)
{
    kpm_resolve_kallsyms();
}

unsigned long find_kernel_symbol_exact(const char *symbol_name)
{
    if (!symbol_name)
        return 0;

    if (!kpm_kallsyms_lookup_name && kpm_resolve_kallsyms())
        return 0;

    return kpm_kallsyms_lookup_name(symbol_name);
}

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name)
{
    char jt_name[KSYM_NAME_LEN];
    unsigned long addr;

    if (!symbol_name)
        return NULL;

    if (!kpm_kallsyms_lookup_name && kpm_resolve_kallsyms())
        return NULL;

    /*
     * Prefer the CFI jump-table trampoline: it is page-aligned and starts with
     * "bti c; b <real body>", so a bl to it always lands on an instruction
     * boundary. Resolving the plain symbol can hand back an alias/thunk
     * interior and the bl then lands mid-instruction (panic).
     */
    if (snprintf(jt_name, sizeof(jt_name), "__cfi_jt_%s", symbol_name) <
        (int)sizeof(jt_name)) {
        addr = kpm_kallsyms_lookup_name(jt_name);
        if (addr)
            return (void *)addr;
    }

    addr = kpm_kallsyms_lookup_name(symbol_name);
    return addr ? (void *)addr : NULL;
}
EXPORT_SYMBOL(ksu_resolve_symbol_for_functable_hook);
EXPORT_SYMBOL(find_kernel_symbol_exact);
