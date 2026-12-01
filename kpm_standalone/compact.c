/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone KPM loader: symbol table.
 *
 * Derived from SukiSU-KPM-Module kernel/kpm/compact.c (GPL-2.0-or-later).
 * The manager-specific entries (is_su_allow_uid / get_ap_mod_exclude /
 * is_uid_should_umount / is_current_uid_manager / get_manager_uid /
 * sukisu_set_manager_uid) are REMOVED: they read SukiSU runtime state that a
 * standalone module does not own, and referencing them is exactly what makes
 * the original kernelsu.ko collide with another manager's module.
 *
 * What remains is what a KPM actually asks the environment for: the
 * KernelPatch environment symbols (kpver / kf_strncat / compat_copy_to_user)
 * plus a kallsyms fallback routed through our own resolver, because
 * kallsyms_lookup_name() is not exported to modules.
 */

#include <linux/export.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/uaccess.h>

#include "kpm.h"
#include "compact.h"
#include "symbol_resolver.h"

/* KernelPatch environment symbols referenced as UND by KPM modules. */
int kpm_kpver = 5;

static char *kpm_kf_strncat(char *dest, const char *src, size_t count)
{
    return strncat(dest, src, count);
}

static int kpm_compat_copy_to_user(void __user *to, const void *from, int n)
{
    return copy_to_user(to, from, n) ? -EFAULT : n;
}

struct CompactAddressSymbol {
    const char *symbol_name;
    void *addr;
};

static struct CompactAddressSymbol address_symbol[] = {
    { "kallsyms_lookup_name", (void *)find_kernel_symbol_exact },
    { "compact_find_symbol", (void *)sukisu_compact_find_symbol },
    { "kpver", &kpm_kpver },
    { "kf_strncat", (void *)kpm_kf_strncat },
    { "compat_copy_to_user", (void *)kpm_compat_copy_to_user },
};

unsigned long sukisu_compact_find_symbol(const char *name)
{
    int i;
    unsigned long addr;

    for (i = 0;
         i < (int)(sizeof(address_symbol) / sizeof(struct CompactAddressSymbol));
         i++) {
        struct CompactAddressSymbol *symbol = &address_symbol[i];

        if (strcmp(name, symbol->symbol_name) == 0)
            return (unsigned long)symbol->addr;
    }

    addr = find_kernel_symbol_exact(name);
    if (addr)
        return addr;

    return 0;
}
EXPORT_SYMBOL(sukisu_compact_find_symbol);
