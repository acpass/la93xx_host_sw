/* SPDX-License-Identifier: GPL-2.0 */
#ifndef LA9310_VLINK_H
#define LA9310_VLINK_H

struct la9310_dev;
struct pci_dev;
#ifdef LA9310_PCIE_VLINK
bool la9310_vlink_is_enabled(void);
int la9310_vlink_configure(void);
int la9310_vlink_mod_init(void);
void la9310_vlink_mod_exit(void);
int la9310_vlink_quiesce_and_invalidate(struct pci_dev *ep);
int la9310_vlink_resume(struct pci_dev *ep);
int la9310_vlink_prepare_probe(struct pci_dev *pdev, bool *verify_reset);
int la9310_vlink_probe(struct la9310_dev *dev);
void la9310_vlink_remove(struct la9310_dev *dev);
#else
static inline bool la9310_vlink_is_enabled(void) { return false; }
#endif
#endif
