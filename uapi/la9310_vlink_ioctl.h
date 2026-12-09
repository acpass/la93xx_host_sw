/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef LA9310_VLINK_IOCTL_H
#define LA9310_VLINK_IOCTL_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint32_t __u32;
#endif

/* Native-endian fixed-width fields, four-byte aligned on both ILP32 and LP64. */
struct la9310_vlink_status {
	__u32 struct_size;
	__u32 online;
	__u32 epoch;
	__u32 m4_state;
	__u32 m4_proto_ver;
	__u32 m4_flags;
	__u32 host_flags;
	__u32 h2m_used;
	__u32 m2h_used;
	__u32 m4_uptime_ms;
	__u32 m4_rx_drops;
	__u32 outbound_active_mask;
	__u32 bus_master_enabled;
	__u32 msi_enabled;
	__u32 iqflood_bytes;
	__u32 scratch_bytes;
	__u32 last_load_ms;
	__u32 sentinels_ok;
};

#define LA9310_MAINT_FLAG_NONE     0U
#define LA9310_MAINT_FLAG_NONBLOCK 1U
/* Permit hard reset after failed RF quiescence only with confirmed PCI isolation. */
#define LA9310_MAINT_FLAG_FORCE_RESET (1U << 1)
#define LA9310_MAINT_FLAG_ALLOW_VSPA_DEGRADED (1U << 2)

struct la9310_maint_reload_req {
	char fw_name[100]; /* Empty selects the last successfully loaded image. */
	__u32 flags;
	__u32 timeout_ms; /* Zero selects 4000 ms. */
	__u32 new_epoch;
	__u32 load_ms;
	__u32 total_ms;
	__u32 outbound_active_mask;
	__u32 bus_master_enabled;
	__u32 msi_enabled;
	__u32 sentinels_ok;
};

struct la9310_maint_reload_ex_req {
	__u32 struct_size;
	__u32 flags;
	__u32 timeout_ms;
	char m4_fw_name[100];
	char vspa_fw_name[100];
	__u32 new_epoch;
	__u32 load_ms;
	__u32 vspa_load_ms;
	__u32 total_ms;
	__u32 outbound_active_mask;
	__u32 bus_master_enabled;
	__u32 msi_enabled;
	__u32 sentinels_ok;
	__u32 m4_flags;
	__u32 vspa_loaded;
	__u32 vspa_proto_ver;
};

#define LA9310_MAINT_IOCTL_RELOAD_EX _IOWR('V', 0x12, struct la9310_maint_reload_ex_req)
#define LA9310_VLINK_IOCTL_GET_STATUS _IOR('V', 0x01, struct la9310_vlink_status)
#define LA9310_MAINT_IOCTL_GET_STATUS _IOR('V', 0x10, struct la9310_vlink_status)
#define LA9310_MAINT_IOCTL_RELOAD _IOWR('V', 0x11, struct la9310_maint_reload_req)

#endif
