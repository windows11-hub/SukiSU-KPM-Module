/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Standalone KPM loader: minimal symbol resolver interface.
 *
 * Replaces SukiSU's kernel/infra/symbol_resolver.h for the standalone build.
 * The original resolves against the manager's own symbol table and requires
 * ksu_init_symbol_resolver() to have run at module init; a standalone loader
 * has neither, so every lookup here goes straight to kallsyms.
 */
#ifndef __KPM_STANDALONE_SYMBOL_RESOLVER_H
#define __KPM_STANDALONE_SYMBOL_RESOLVER_H

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name);
unsigned long find_kernel_symbol_exact(const char *symbol_name);
void ksu_init_symbol_resolver(void);

#endif
