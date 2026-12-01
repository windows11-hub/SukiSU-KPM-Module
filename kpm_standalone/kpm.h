#ifndef __SUKISU_KPM_H
#define __SUKISU_KPM_H

/*
 * Standalone build: the manager-facing prototypes (sukisu_handle_kpm /
 * sukisu_is_kpm_control_code / do_kpm) are gone -- this module has no ioctl
 * front end and exports nothing. Only the constants KPMs and the loader
 * share remain.
 */

#include <linux/types.h>
#include <linux/ioctl.h>

/* KPM control codes (must match the KPM ABI the loader was ported from). */
#define CMD_KPM_CONTROL 1
#define CMD_KPM_CONTROL_MAX 10

#define KPM_NAME_LEN 32
#define KPM_ARGS_LEN 1024

#endif
