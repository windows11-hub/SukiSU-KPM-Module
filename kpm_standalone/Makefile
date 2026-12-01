# SPDX-License-Identifier: GPL-2.0-or-later
#
# Out-of-tree build of the standalone KPM loader.
#
#   make KDIR=/opt/ddk/kdir/android15-6.6 CC=clang
#
# The DDK image already sets CROSS_COMPILE/ARCH/LLVM, so KDIR is the only
# required variable in that container.

KDIR ?= /opt/ddk/kdir/android15-6.6

PWD := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

install:
	$(MAKE) -C $(KDIR) M=$(PWD) modules_install

.PHONY: all clean install
