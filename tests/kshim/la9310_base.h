#ifndef __LA9310_BASE_H__
#define __LA9310_BASE_H__
#define _PCI_UTILITIES_H

#include "kshim_all.h"

#define LA9310_MEM_REGION_CCSR 0
#define LA9310_MEM_REGION_TCMU 2
#define DCR_OFFSET 0x0000u
#define LA9310_BOOT_HSHAKE_SCRATCH_REG 0
#define LA9310_HOST_START_CLOCK_CONFIG 0x11111111u
#define LA9310_HOST_COMPLETE_CLOCK_CONFIG 0x22222222u
#define LA9310_HOST_START_DRIVER_INIT 0x33333333u
#define LA9310_BOOT_HDR_BYPASS_BOOT_PLUGIN 0x1u
#define LA9310_BOOT_HDR_BYPASS_BOOT_EDMA 0x2u
#define LA9310_EP_DMA_BUF_PHYS_ADDR 0xA0000000u
#define LA9310_EP_FREERTOS_LOAD_ADDR 0x1F800000u
#define LA9310_SCRATCH_OUTBOUND_WIN 0u
#define PREAMBLE 0x55AA55AAu

#define PCIE_RHOM_DBI_BASE 0x1000u
#define PCIE_ATU_VIEWPORT 0x900u
#define PCIE_ATU_REGION_OUTBOUND 0x0u
#define PCIE_ATU_CR1 0x904u
#define PCIE_ATU_TYPE_MEM 0x0u
#define PCIE_ATU_CR2 0x908u
#define PCIE_ATU_ENABLE (1u << 31)
#define PCIE_ATU_LOWER_BASE 0x90Cu
#define PCIE_ATU_UPPER_BASE 0x910u
#define PCIE_ATU_LIMIT 0x914u
#define PCIE_ATU_LOWER_TARGET 0x918u
#define PCIE_ATU_UPPER_TARGET 0x91Cu
#define AMBA_ERROR_RESPONSE_DEFAULT_OFF 0x8D0u
#define AMBA_ERROR_RESPONSE_DEFAULT_VALUE 0u

struct la9310_ccsr_dcr {
    u32 scratchrw[4];
};

struct la9310_boot_header {
    u32 preamble;
    u32 bl_src_offset;
    u32 bl_size;
    u32 bl_dest;
    u32 bl_entry;
    u32 reserved;
};

struct la9310_mem_region_info {
    void __iomem *vaddr;
    size_t size;
};

struct la9310_dev {
    struct device *dev;
    struct pci_dev *pdev;
    struct la9310_mem_region_info mem_regions[4];
    struct {
        struct {
            size_t size;
        } iqflood_buf;
    } dma_info;
};

static const char *firmware_name = FIRMWARE_RTOS;
static inline int la9310_map_mem_regions(struct la9310_dev *d) { (void)d; return 0; }

#endif
