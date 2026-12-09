// SPDX-License-Identifier: GPL-2.0
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/firmware.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/of_gpio.h>
#include <linux/gpio.h>
#include <linux/pci.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/suspend.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "la9310_base.h"
#include "la9310_vlink.h"
#include <la9310_proto/link_frame.h>
#include <la9310_proto/vlink_ring.h>
#include <la9310_vlink_ioctl.h>

#define STRICT_FIRMWARE "la9310_strict_vlink.bin"
#define ATU_WINDOWS 4
#define VLINK_MONITOR_POLL_MS 50
#define VLINK_MONITOR_RETRY_BACKOFF_MS 250
#define VLINK_MONITOR_MAX_ACTIVE_RETRIES 5

static int pcie_vlink = 1;
static int iqflood_size_mb = -1;
module_param(pcie_vlink, int, 0444);
MODULE_PARM_DESC(pcie_vlink, "Enable the isolated BAR2 transport (default 1)");
module_param(iqflood_size_mb, int, 0444);
MODULE_PARM_DESC(iqflood_size_mb, "IQFlood allocation in MiB (0 in strict mode, 32 in legacy mode)");

struct la9310_vlink_fh {
	struct mutex rx_mutex, tx_mutex;
	u32 epoch;
};

/* io_rwsem protects device lifetime, MMIO and epoch publication. Each
 * direction also serializes callers sharing the same open file description.
 * The timer only wakes waiters and never touches the BARs.
 */
static struct {
	struct rw_semaphore io_rwsem;
	spinlock_t owner_lock;
	struct la9310_vlink_fh *owner_fh;
	u32 owner_epoch;
	wait_queue_head_t wq;
	struct timer_list poll_timer;
	struct delayed_work monitor_work;
	atomic_t monitor_enabled;
	atomic_t wake_seq;
	atomic_t pub_online, pub_epoch;
	bool online, peer_lost, session_dirty, allow_reprobe;
	bool pm_quiesced, quarantine_probe_attempted;
	u32 rf_quiesce_ack_count;
	unsigned int recover_retries;
	u64 mod_instance_id;
	u32 epoch, active_epoch, last_load_ms, scratch_bytes;
	struct pci_dev *pdev;
	struct pci_dev *quarantined_pdev;
	void *quarantined_scratch;
	dma_addr_t quarantined_dma;
	const struct firmware *preloaded_fw;
	struct la9310_dev *la9310_dev;
	void __iomem *vlink_mmio, *dbi_mmio;
	struct device *rc_dev;
	struct pci_bus *root_bus;
	int domain;
	u8 busnr, devfn;
	int last_probe_rc;
	char current_fw[FIRMWARE_NAME_SIZE], pending_fw_name[FIRMWARE_NAME_SIZE];
	ktime_t reload_deadline;
} vlink;

static DEFINE_MUTEX(g_maint_mutex);
/* Protects firmware selection and the preloaded image across a synchronous probe.
 * Acquire before io_rwsem. Never hold across PCI removal or enumeration.
 */
static DEFINE_MUTEX(fw_mutex);

bool la9310_vlink_is_enabled(void)
{
	return pcie_vlink != 0;
}

int la9310_vlink_configure(void)
{
	int expected = pcie_vlink ? 0 : 32;

	if (iqflood_size_mb == -1)
		iqflood_size_mb = expected;
	return iqflood_size_mb == expected ? 0 : -EINVAL;
}

/* Build addresses from the wire struct, never load/store through the pointer. */
static la9310_vlink_ctrl_t __iomem *ctrl(void __iomem *region)
{
	return region + LA9310_VLINK_OFF_CTRL;
}

static void write_flush(u32 value, void __iomem *addr)
{
	iowrite32(value, addr);
	ioread32(addr);
}

static bool sentinels_ok(void __iomem *region)
{
	unsigned int i;

	for (i = 0; i < LA9310_VLINK_SENTINEL_WORDS; i++) {
		if (ioread32(region + LA9310_VLINK_OFF_HEAD_SENTINEL + i * 4) !=
		    LA9310_VLINK_SENTINEL_HEAD ||
		    ioread32(region + LA9310_VLINK_OFF_TAIL_SENTINEL + i * 4) !=
		    LA9310_VLINK_SENTINEL_TAIL)
			return false;
	}
	return true;
}

static bool layout_ok(void __iomem *region)
{
	la9310_vlink_ctrl_t __iomem *c = ctrl(region);

	return ioread32(&c->magic) == LA9310_VLINK_MAGIC &&
	       ioread32(&c->layout_ver) == LA9310_VLINK_LAYOUT_VER &&
	       ioread32(&c->ring_size) == LA9310_VLINK_RING_SIZE &&
	       (ioread32(&c->m4_proto_ver) >> 16) == LA9310_PROTO_VERSION_MAJOR &&
	       sentinels_ok(region);
}

static void wake_io(void)
{
	atomic_inc(&vlink.wake_seq);
	wake_up_all(&vlink.wq);
}

static bool published(u32 epoch)
{
	return atomic_read_acquire(&vlink.pub_online) &&
	       (u32)atomic_read(&vlink.pub_epoch) == epoch;
}

static bool required_flags(u32 flags)
{
	return (flags & LA9310_VLINK_M4_REQUIRED_FLAGS) == LA9310_VLINK_M4_REQUIRED_FLAGS;
}

/* Readers may observe the same fault concurrently. Retire the epoch once. */
static void latch_peer_loss(void)
{
	spin_lock_bh(&vlink.owner_lock);
	if (vlink.online) {
		vlink.online = false;
		vlink.peer_lost = true;
		atomic_set(&vlink.pub_online, 0);
		atomic_inc(&vlink.pub_epoch);
	}
	spin_unlock_bh(&vlink.owner_lock);
	wake_io();
}

static u32 __iomem *boot_handshake(void __iomem *ccsr)
{
	struct la9310_ccsr_dcr __iomem *dcr = ccsr + DCR_OFFSET;

	return &dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG];
}

static bool session_ok(u32 epoch)
{
	la9310_vlink_ctrl_t __iomem *c;

	if (!published(epoch) || epoch != vlink.active_epoch)
		return false;
	c = ctrl(vlink.vlink_mmio);
	if (pci_channel_offline(vlink.pdev) ||
	    ioread32(boot_handshake(vlink.la9310_dev->mem_regions[LA9310_MEM_REGION_CCSR].vaddr))
		    != LA9310_HOST_START_DRIVER_INIT || !layout_ok(vlink.vlink_mmio) ||
	    !required_flags(ioread32(&c->m4_flags)) || ioread32(&c->m4_epoch) != epoch ||
	    ioread32(&c->m4_state) != LA9310_VLINK_STATE_ACTIVE) {
		latch_peer_loss();
		return false;
	}
	return true;
}

static void copy_ring(void __iomem *region, bool tx, u32 idx, u8 *buf, size_t n)
{
	void __iomem *data = region + (tx ? LA9310_VLINK_OFF_H2M_DATA :
					    LA9310_VLINK_OFF_M2H_DATA);
	size_t i;

	dma_rmb();
	for (i = 0; i < n; i++) {
		if (tx)
			iowrite8(buf[i], data + idx);
		else
			buf[i] = ioread8(data + idx);
		idx = (idx + 1) & LA9310_VLINK_RING_MASK;
	}
}

/* Return free space for TX, queued bytes for RX, or an invalid peer index. */
static int ring_available(void __iomem *region, bool tx, u32 *idx)
{
	la9310_vlink_ctrl_t __iomem *c = ctrl(region);
	u32 head = ioread32(tx ? &c->h2m_head : &c->m2h_head);
	u32 tail = ioread32(tx ? &c->h2m_tail : &c->m2h_tail);

	if (head >= LA9310_VLINK_RING_SIZE || tail >= LA9310_VLINK_RING_SIZE)
		return -EIO;
	*idx = tx ? head : tail;
	return tx ? la9310_vlink_ring_free(head, tail, LA9310_VLINK_RING_SIZE) :
		    la9310_vlink_ring_used(head, tail, LA9310_VLINK_RING_SIZE);
}

static void advance_ring(void __iomem *region, bool tx, u32 idx, size_t n)
{
	la9310_vlink_ctrl_t __iomem *c = ctrl(region);

	/* Complete data reads as well as writes before relinquishing slots. */
	mb();
	dma_wmb();
	write_flush((idx + n) & LA9310_VLINK_RING_MASK, tx ? &c->h2m_head : &c->m2h_tail);
}

/* The viewport selector is shared by all windows. Caller holds io_rwsem
 * exclusively during boot, isolation, and status snapshots.
 */
static u32 outbound_mask(void __iomem *dbi)
{
	unsigned int i;
	u32 mask = 0;

	for (i = 0; i < ATU_WINDOWS; i++) {
		iowrite32(PCIE_ATU_REGION_OUTBOUND | i, dbi + PCIE_ATU_VIEWPORT);
		if (ioread32(dbi + PCIE_ATU_VIEWPORT) != (PCIE_ATU_REGION_OUTBOUND | i))
			return U32_MAX;
		if (ioread32(dbi + PCIE_ATU_CR2) & PCIE_ATU_ENABLE)
			mask |= BIT(i);
	}
	return mask;
}

static int isolate_ep(struct pci_dev *pdev, void __iomem *dbi)
{
	unsigned int i;
	u16 cmd;
	int ret = dbi ? 0 : -EIO;

	if (pci_channel_offline(pdev))
		return -EIO;
	if (dbi) {
		for (i = 0; i < ATU_WINDOWS; i++) {
			iowrite32(PCIE_ATU_REGION_OUTBOUND | i, dbi + PCIE_ATU_VIEWPORT);
			if (ioread32(dbi + PCIE_ATU_VIEWPORT) != (PCIE_ATU_REGION_OUTBOUND | i)) {
				ret = -EIO;
				break;
			}
			write_flush(0, dbi + PCIE_ATU_CR2);
		}
		if (outbound_mask(dbi))
			ret = -EIO;
	}
	pci_clear_master(pdev);
	if (!pci_wait_for_pending_transaction(pdev) ||
	    pci_read_config_word(pdev, PCI_COMMAND, &cmd) || (cmd & PCI_COMMAND_MASTER))
		ret = -EIO;
	return ret;
}

static int msi_status(struct pci_dev *pdev, u32 *enabled)
{
	u16 flags;

	*enabled = pci_dev_msi_enabled(pdev);
	if (pdev->msi_cap) {
		if (pci_read_config_word(pdev, pdev->msi_cap + PCI_MSI_FLAGS, &flags))
			return -EIO;
		*enabled |= !!(flags & PCI_MSI_FLAGS_ENABLE);
	}
	if (pdev->msix_cap) {
		if (pci_read_config_word(pdev, pdev->msix_cap + PCI_MSIX_FLAGS, &flags))
			return -EIO;
		*enabled |= !!(flags & PCI_MSIX_FLAGS_ENABLE);
	}
	return 0;
}

static int program_scratch(void __iomem *dbi, dma_addr_t dma)
{
	u32 base = LA9310_EP_DMA_BUF_PHYS_ADDR;

	iowrite32(PCIE_ATU_REGION_OUTBOUND | LA9310_SCRATCH_OUTBOUND_WIN,
		  dbi + PCIE_ATU_VIEWPORT);
	if (ioread32(dbi + PCIE_ATU_VIEWPORT) !=
	    (PCIE_ATU_REGION_OUTBOUND | LA9310_SCRATCH_OUTBOUND_WIN))
		return -EIO;
	iowrite32(base, dbi + PCIE_ATU_LOWER_BASE);
	iowrite32(0, dbi + PCIE_ATU_UPPER_BASE);
	iowrite32(base + SZ_256K - 1, dbi + PCIE_ATU_LIMIT);
	iowrite32(lower_32_bits(dma), dbi + PCIE_ATU_LOWER_TARGET);
	iowrite32(upper_32_bits(dma), dbi + PCIE_ATU_UPPER_TARGET);
	iowrite32(PCIE_ATU_TYPE_MEM, dbi + PCIE_ATU_CR1);
	iowrite32(PCIE_ATU_ENABLE, dbi + PCIE_ATU_CR2);
	return (ioread32(dbi + PCIE_ATU_CR2) & PCIE_ATU_ENABLE) ? 0 : -EIO;
}

static ktime_t phase_deadline(unsigned int ms)
{
	ktime_t deadline = ktime_add_ms(ktime_get_boottime(), ms);

	if (vlink.reload_deadline && vlink.reload_deadline < deadline)
		return vlink.reload_deadline;
	return deadline;
}

static int load_image(struct device *dev, const char *name, const struct firmware **image)
{
	int rc = request_firmware_direct(image, name, dev);

	if (rc)
		return rc;
	if (!(*image)->size || (*image)->size > LA9310_VLINK_STRICT_FW_MAX_BYTES) {
		release_firmware(*image);
		*image = NULL;
		return -EINVAL;
	}
	return 0;
}

static bool bootrom_waiting(void __iomem *ccsr, void __iomem *tcmu)
{
	struct la9310_boot_header __iomem *boot = tcmu;

	return !ioread32(boot_handshake(ccsr)) &&
	       ioread32(&boot->preamble) != PREAMBLE;
}

static int wait_strict_ready(void __iomem *region, u32 __iomem *handshake, ktime_t deadline)
{
	while (ioread32(handshake) != LA9310_HOST_START_DRIVER_INIT ||
	       ioread32(&ctrl(region)->m4_state) != LA9310_VLINK_STATE_STRICT_READY ||
	       !layout_ok(region)) {
		if (ktime_get_boottime() >= deadline)
			return -ETIMEDOUT;
		usleep_range(500, 1000);
	}
	return 0;
}

static int boot_firmware(struct la9310_dev *dev, const struct firmware *fw, void *scratch)
{
	void __iomem *ccsr = dev->mem_regions[LA9310_MEM_REGION_CCSR].vaddr;
	void __iomem *tcmu = dev->mem_regions[LA9310_MEM_REGION_TCMU].vaddr;
	struct la9310_boot_header __iomem *boot = tcmu;
	u32 __iomem *handshake = boot_handshake(ccsr);
	la9310_vlink_ctrl_t __iomem *c = ctrl(tcmu + LA9310_VLINK_TCMU_OFFSET);
	ktime_t deadline;
	u32 flags = LA9310_BOOT_HDR_BYPASS_BOOT_PLUGIN;

	/* Reset-only handoff while BootROM awaits PREAMBLE. A driver rebind
	 * alone does not return a running M4 to BootROM.
	 */
	if (!bootrom_waiting(ccsr, tcmu))
		return -EBUSY;
	write_flush(0, &c->host_epoch);
	write_flush(0, &c->host_flags);
	write_flush(0, &c->h2m_head);
	write_flush(0, &c->m2h_tail);
	write_flush(0, &c->m4_state);
	write_flush(0, &c->magic);
	memcpy(scratch, fw->data, fw->size);
	dma_wmb();

#ifndef BOOTROM_USE_EDMA
	flags |= LA9310_BOOT_HDR_BYPASS_BOOT_EDMA;
#endif
	iowrite32(0, &boot->bl_src_offset);
	iowrite32(fw->size, &boot->bl_size);
	iowrite32(LA9310_EP_FREERTOS_LOAD_ADDR, &boot->bl_dest);
	iowrite32(LA9310_EP_FREERTOS_LOAD_ADDR, &boot->bl_entry);
	iowrite32(flags, &boot->reserved);
	wmb();
	write_flush(PREAMBLE, &boot->preamble);

	deadline = phase_deadline(2000);
	while (ioread32(handshake) != LA9310_HOST_START_CLOCK_CONFIG) {
		if (ktime_get_boottime() >= deadline)
			return -ETIMEDOUT;
		usleep_range(500, 1000);
	}
	write_flush(LA9310_HOST_COMPLETE_CLOCK_CONFIG, handshake);
	return wait_strict_ready(tcmu + LA9310_VLINK_TCMU_OFFSET, handshake, deadline);
}

static int verify_first_om(void __iomem *region, u32 epoch)
{
	la9310_link_hdr_t hdr = {
		.magic = LA9310_LINK_MAGIC,
		.proto_major = LA9310_PROTO_VERSION_MAJOR,
		.proto_minor = LA9310_PROTO_VERSION_MINOR,
		.msg_type = LA9310_LINK_MSG_OM_REQ,
		.seq = 1,
		.payload_crc16 = LA9310_LINK_CRC16_INIT,
	};
	u8 frame[LA9310_LINK_HDR_BYTES + LA9310_OM_TELEMETRY_BYTES];
	u8 *payload = frame + LA9310_LINK_HDR_BYTES;
	la9310_om_telemetry_t telemetry;
	ktime_t deadline = phase_deadline(1000);
	u32 idx;
	int n;

	n = ring_available(region, true, &idx);
	if (n != LA9310_VLINK_RING_USABLE || idx)
		return -EPROTO;
	la9310_link_hdr_pack_with_crc(&hdr, frame);
	copy_ring(region, true, 0, frame, LA9310_LINK_HDR_BYTES);
	advance_ring(region, true, 0, LA9310_LINK_HDR_BYTES);
	for (;;) {
		n = ring_available(region, false, &idx);
		if (n < 0 || idx || ioread32(&ctrl(region)->m4_epoch) != epoch)
			return -EPROTO;
		if (n >= (int)sizeof(frame))
			break;
		if (ktime_get_boottime() >= deadline)
			return -ETIMEDOUT;
		usleep_range(500, 1000);
	}
	copy_ring(region, false, 0, frame, sizeof(frame));
	advance_ring(region, false, 0, sizeof(frame));
	la9310_link_hdr_unpack(frame, &hdr);
	la9310_om_telemetry_unpack(payload, &telemetry);
	if (hdr.magic != LA9310_LINK_MAGIC || hdr.proto_major != LA9310_PROTO_VERSION_MAJOR ||
	    hdr.msg_type != LA9310_LINK_MSG_OM_RESP || hdr.seq != 1 ||
	    hdr.payload_len != LA9310_OM_TELEMETRY_BYTES ||
	    hdr.hdr_crc16 != la9310_link_hdr_compute_crc(frame) ||
	    hdr.payload_crc16 != la9310_link_crc16(payload, LA9310_OM_TELEMETRY_BYTES) ||
	    (telemetry.no_pcie_flags & 0x0f) != 0x0f)
		return -EPROTO;
	return 0;
}

static int activate_epoch(void __iomem *region, u32 epoch)
{
	la9310_vlink_ctrl_t __iomem *c = ctrl(region);
	ktime_t deadline;
	u32 state = ioread32(&c->m4_state);

	if (state == LA9310_VLINK_STATE_ACTIVE ||
	    (state == LA9310_VLINK_STATE_STRICT_READY && ioread32(&c->host_epoch))) {
		/* PARK_REQ leaves the live ring indices untouched until the M4
		 * has drained its protocol work and stopped both directions.
		 */
		write_flush(LA9310_VLINK_HOST_FLAG_PARK_REQ, &c->host_flags);
		deadline = phase_deadline(1000);
		while (ioread32(&c->m4_state) != LA9310_VLINK_STATE_PARKED) {
			if (ioread32(&c->m4_state) == LA9310_VLINK_STATE_FAULT)
				return -EIO;
			if (ktime_get_boottime() >= deadline)
				return -ETIMEDOUT;
			usleep_range(500, 1000);
		}
	} else if (state != LA9310_VLINK_STATE_STRICT_READY && state != LA9310_VLINK_STATE_PARKED) {
		return -EPROTO;
	}
	/* A timed-out activation may still be in flight when we retry. */
	if (state == LA9310_VLINK_STATE_PARKED && ioread32(&c->host_epoch) &&
	    !(ioread32(&c->host_flags) & LA9310_VLINK_HOST_FLAG_PARK_REQ))
		return -EAGAIN;
	if (ioread32(&c->h2m_tail) || ioread32(&c->m2h_head))
		return -EPROTO;
	/* Clearing PARK_REQ must not expose the old epoch to the parked M4. */
	write_flush(0, &c->host_epoch);
	iowrite32(0, &c->h2m_head);
	iowrite32(0, &c->m2h_tail);
	iowrite32(LA9310_VLINK_HOST_FLAG_ONLINE | LA9310_VLINK_HOST_FLAG_OUTBOUND_OFF |
		  LA9310_VLINK_HOST_FLAG_MSI_OFF, &c->host_flags);
	wmb();
	ioread32(&c->host_flags);
	write_flush(epoch, &c->host_epoch);
	deadline = phase_deadline(1000);
	while (ioread32(&c->m4_epoch) != epoch ||
	       ioread32(&c->m4_state) != LA9310_VLINK_STATE_ACTIVE) {
		if (ioread32(&c->m4_state) == LA9310_VLINK_STATE_FAULT)
			return -EIO;
		if (ktime_get_boottime() >= deadline)
			return -ETIMEDOUT;
		usleep_range(500, 1000);
	}
	return verify_first_om(region, epoch);
}

/* Called exclusively. Never recycle an epoch that a stale fd could retain. */
static int start_session(void __iomem *region, struct pci_dev *pdev)
{
	la9310_vlink_ctrl_t __iomem *c = ctrl(region);
	u32 epoch;
	int rc;

	if (pci_channel_offline(pdev) || !layout_ok(region) ||
	    !required_flags(ioread32(&c->m4_flags)))
		return -EPROTO;
	if (vlink.epoch == U32_MAX)
		return -EOVERFLOW;
	epoch = ++vlink.epoch;
	rc = activate_epoch(region, epoch);
	if (rc)
		return rc;
	if (!layout_ok(region) || !required_flags(ioread32(&c->m4_flags)) ||
	    ioread32(&c->m4_epoch) != epoch ||
	    ioread32(&c->m4_state) != LA9310_VLINK_STATE_ACTIVE)
		return -EPROTO;
	if (vlink.reload_deadline && ktime_get_boottime() >= vlink.reload_deadline)
		return -ETIMEDOUT;
	vlink.active_epoch = epoch;
	vlink.peer_lost = false;
	WRITE_ONCE(vlink.recover_retries, 0);
	spin_lock_bh(&vlink.owner_lock);
	vlink.session_dirty = false;
	vlink.online = true;
	atomic_set(&vlink.pub_epoch, epoch);
	atomic_set_release(&vlink.pub_online, 1);
	spin_unlock_bh(&vlink.owner_lock);
	return 0;
}

static void cache_controller(struct pci_dev *pdev)
{
	struct pci_host_bridge *bridge = pci_find_host_bridge(pdev->bus);
	struct device *rc_dev = bridge ? bridge->dev.parent : NULL;
	struct pci_bus *bus = bridge ? bridge->bus : NULL;

	if (bus != vlink.root_bus) {
		if (bus)
			get_device(&bus->dev);
		if (vlink.root_bus)
			put_device(&vlink.root_bus->dev);
		vlink.root_bus = bus;
	}
	if (rc_dev != vlink.rc_dev) {
		get_device(rc_dev);
		put_device(vlink.rc_dev);
		vlink.rc_dev = rc_dev;
	}
	vlink.domain = pci_domain_nr(pdev->bus);
	vlink.busnr = pdev->bus->number;
	vlink.devfn = pdev->devfn;
}

static bool reset_target(struct pci_dev *pdev)
{
	return vlink.allow_reprobe && pci_domain_nr(pdev->bus) == vlink.domain &&
	       pdev->bus->number == vlink.busnr && pdev->devfn == vlink.devfn &&
	       pci_find_host_bridge(pdev->bus)->dev.parent == vlink.rc_dev;
}

/* Preserve the raw command register for quarantine proof. One freshly
 * enumerated function may attempt that proof per maintenance reset, even if
 * PCI setup fails before the BARs become available.
 */
int la9310_vlink_prepare_probe(struct pci_dev *pdev, bool *verify_reset)
{
	u16 cmd;
	int rc = 0;

	mutex_lock(&fw_mutex);
	*verify_reset = !!vlink.quarantined_scratch;
	if (!*verify_reset)
		goto out;
	down_write(&vlink.io_rwsem);
	if (!reset_target(pdev) || pdev == vlink.quarantined_pdev ||
	    vlink.quarantine_probe_attempted) {
		rc = -EBUSY;
	} else {
		vlink.quarantine_probe_attempted = true;
		if (pci_read_config_word(pdev, PCI_COMMAND, &cmd) || (cmd & PCI_COMMAND_MASTER)) {
			dev_err(&pdev->dev, "Missing post-reset BusMaster proof; retaining ROM scratch\n");
			rc = -EIO;
			vlink.last_probe_rc = rc;
		}
	}
	up_write(&vlink.io_rwsem);
out:
	mutex_unlock(&fw_mutex);
	return rc;
}

static int release_reset_quarantine(struct pci_dev *pdev, void __iomem *dbi,
				    void __iomem *ccsr, void __iomem *tcmu)
{
	u16 cmd;

	if (!reset_target(pdev) || pdev == vlink.quarantined_pdev ||
	    !vlink.quarantine_probe_attempted || pci_channel_offline(pdev) ||
	    pci_read_config_word(pdev, PCI_COMMAND, &cmd) || (cmd & PCI_COMMAND_MASTER) ||
	    outbound_mask(dbi) || !bootrom_waiting(ccsr, tcmu) ||
	    !pci_wait_for_pending_transaction(pdev)) {
		dev_err(&pdev->dev, "Missing post-reset BootROM/DMA proof; retaining ROM scratch\n");
		return -EIO;
	}
	dma_free_coherent(&vlink.quarantined_pdev->dev, SZ_256K,
			  vlink.quarantined_scratch, vlink.quarantined_dma);
	pci_dev_put(vlink.quarantined_pdev);
	vlink.quarantined_pdev = NULL;
	vlink.quarantined_scratch = NULL;
	vlink.quarantined_dma = 0;
	vlink.scratch_bytes = 0;
	module_put(THIS_MODULE);
	return 0;
}

static void start_monitor(void)
{
	atomic_set(&vlink.monitor_enabled, 1);
	schedule_delayed_work(&vlink.monitor_work, msecs_to_jiffies(VLINK_MONITOR_POLL_MS));
}

static void stop_monitor(void)
{
	atomic_set(&vlink.monitor_enabled, 0);
	cancel_delayed_work_sync(&vlink.monitor_work);
}

int la9310_vlink_probe(struct la9310_dev *dev)
{
	struct la9310_mem_region_info *ccsr = &dev->mem_regions[LA9310_MEM_REGION_CCSR];
	struct la9310_mem_region_info *tcmu = &dev->mem_regions[LA9310_MEM_REGION_TCMU];
	struct pci_dev *pdev = dev->pdev;
	void __iomem *dbi = NULL, *region;
	void *scratch = NULL;
	dma_addr_t dma = 0;
	const struct firmware *local_fw = NULL, *fw;
	ktime_t start;
	u32 msi;
	int rc = 0;

	mutex_lock(&fw_mutex);
	down_read(&vlink.io_rwsem);
	if (vlink.pdev || ((vlink.quarantined_scratch || vlink.preloaded_fw) && !reset_target(pdev)))
		rc = -EBUSY;
	up_read(&vlink.io_rwsem);
	if (rc)
		goto unlock_fw;
	fw = vlink.preloaded_fw;
	if (!fw) {
		rc = load_image(dev->dev, vlink.current_fw, &local_fw);
		fw = local_fw;
	}

	down_write(&vlink.io_rwsem);
	cache_controller(pdev);
	if (rc)
		goto out;
	rc = la9310_map_mem_regions(dev);
	if (!ccsr->vaddr || ccsr->size < PCIE_RHOM_DBI_BASE + PCIE_ATU_UPPER_TARGET + 4) {
		rc = rc ?: -ENXIO;
		goto fail;
	}
	dbi = ccsr->vaddr + PCIE_RHOM_DBI_BASE;
	if (rc || !tcmu->vaddr || tcmu->size < SZ_64K) {
		rc = rc ?: -ENXIO;
		goto fail;
	}
	region = tcmu->vaddr + LA9310_VLINK_TCMU_OFFSET;
	if (vlink.quarantined_scratch) {
		rc = release_reset_quarantine(pdev, dbi, ccsr->vaddr, tcmu->vaddr);
		if (rc)
			goto fail;
	}
	rc = isolate_ep(pdev, dbi);
	if (rc)
		goto fail;
	write_flush(AMBA_ERROR_RESPONSE_DEFAULT_VALUE, dbi + AMBA_ERROR_RESPONSE_DEFAULT_OFF);
	if (!bootrom_waiting(ccsr->vaddr, tcmu->vaddr)) {
		rc = -EBUSY;
		goto fail;
	}
	/* Pin before granting DMA so concurrent module teardown can never
	 * race acquisition of the quarantine reference on an isolation error.
	 */
	if (!try_module_get(THIS_MODULE)) {
		rc = -ENODEV;
		goto fail;
	}
	scratch = dma_alloc_coherent(&pdev->dev, SZ_256K, &dma, GFP_KERNEL);
	if (!scratch) {
		module_put(THIS_MODULE);
		rc = -ENOMEM;
		goto fail;
	}
	vlink.scratch_bytes = SZ_256K;
	rc = program_scratch(dbi, dma);
	if (rc)
		goto fail;
	pci_set_master(pdev);
	start = ktime_get_boottime();
	rc = boot_firmware(dev, fw, scratch);
	vlink.last_load_ms = ktime_ms_delta(ktime_get_boottime(), start);
	if (rc)
		goto fail;
	rc = isolate_ep(pdev, dbi);
	if (rc)
		goto quarantine;
	dma_free_coherent(&pdev->dev, SZ_256K, scratch, dma);
	module_put(THIS_MODULE);
	scratch = NULL;
	vlink.scratch_bytes = 0;

	rc = msi_status(pdev, &msi);
	if (rc || msi) {
		rc = -EIO;
		goto fail;
	}
	rc = start_session(region, pdev);
	if (rc)
		goto fail;
	vlink.pm_quiesced = false;
	vlink.la9310_dev = dev;
	vlink.pdev = pdev;
	vlink.vlink_mmio = region;
	vlink.dbi_mmio = dbi;
	goto out;
fail:
	if (isolate_ep(pdev, dbi)) {
		dev_err(dev->dev, "Cannot confirm DMA isolation on probe failure\n");
		if (scratch)
			goto quarantine;
	} else if (scratch) {
		dma_free_coherent(&pdev->dev, SZ_256K, scratch, dma);
		module_put(THIS_MODULE);
		vlink.scratch_bytes = 0;
	}
	goto out;
quarantine:
	/* Transfer the scratch allocation's module reference to quarantine. */
	vlink.allow_reprobe = false;
	vlink.quarantined_scratch = scratch;
	vlink.quarantined_dma = dma;
	vlink.quarantined_pdev = pci_dev_get(pdev);
	dev_err(dev->dev, "DMA isolation failed: quarantining ROM scratch until controller reset\n");
out:
	vlink.last_probe_rc = rc;
	up_write(&vlink.io_rwsem);
	release_firmware(local_fw);
unlock_fw:
	mutex_unlock(&fw_mutex);
	if (!rc)
		start_monitor();
	return rc;
}

static void arm_poll_timer(void)
{
	spin_lock_bh(&vlink.owner_lock);
	if (vlink.online && waitqueue_active(&vlink.wq))
		timer_reduce(&vlink.poll_timer, jiffies + msecs_to_jiffies(1));
	spin_unlock_bh(&vlink.owner_lock);
}

static void poll_tick(struct timer_list *timer)
{
	wake_io();
	arm_poll_timer();
}

/* Called with the write lock, before releasing BAR mappings. */
static void invalidate_io(void)
{
	spin_lock_bh(&vlink.owner_lock);
	vlink.online = false;
	vlink.peer_lost = false;
	atomic_set(&vlink.pub_online, 0);
	atomic_inc(&vlink.pub_epoch);
	spin_unlock_bh(&vlink.owner_lock);
	wake_io();
	del_timer_sync(&vlink.poll_timer);
}

/* Called with io_rwsem write-locked; keep the BAR mapped until isolation
 * and all RF handshake reads have completed.
 */
static int quiesce_m4_rf(struct pci_dev *ep, void __iomem *region)
{
	la9310_vlink_ctrl_t __iomem *c = ctrl(region);
	ktime_t deadline = phase_deadline(200);
	u32 state = ioread32(&c->m4_state);
	u32 flags = ioread32(&c->m4_flags);

	if (!layout_ok(region))
		goto refused;
	if (state == LA9310_VLINK_STATE_ACTIVE || state == LA9310_VLINK_STATE_STRICT_READY ||
	    state == LA9310_VLINK_STATE_PARKED) {
		write_flush(LA9310_VLINK_HOST_FLAG_RESET_PENDING, &c->host_flags);
		for (;;) {
			state = ioread32(&c->m4_state);
			flags = ioread32(&c->m4_flags);
			if (state == LA9310_VLINK_STATE_QUIESCED ||
			    state == LA9310_VLINK_STATE_FAULT || ktime_get_boottime() >= deadline)
				break;
			usleep_range(250, 500);
		}
	}
	if (state == LA9310_VLINK_STATE_QUIESCED) {
		if (flags == U32_MAX || ioread32(&c->m4_state) != state)
			goto refused;
		if (!(flags & LA9310_VLINK_M4_FLAG_RF_QUIESCED)) {
			dev_err(&ep->dev, "M4 reported RF quiescence failure (flags=0x%x)\n", flags);
			return -EIO;
		}
		if (vlink.rf_quiesce_ack_count != U32_MAX)
			WRITE_ONCE(vlink.rf_quiesce_ack_count, vlink.rf_quiesce_ack_count + 1);
		return 0;
	}
refused:
	dev_err(&ep->dev, "RF quiescence timed out or refused (state=%u flags=0x%x)\n", state, flags);
	return -EIO;
}

static int quiesce_and_isolate(struct pci_dev *ep, void __iomem *region, void __iomem *dbi,
			       bool force_reset)
{
	int rf_rc = -EIO;

	if (!pci_channel_offline(ep))
		rf_rc = quiesce_m4_rf(ep, region);
	if (isolate_ep(ep, dbi)) {
		dev_err(&ep->dev, "Could not isolate endpoint DMA\n");
		return -EIO;
	}
	return force_reset ? 0 : rf_rc;
}

int la9310_vlink_quiesce_and_invalidate(struct pci_dev *ep)
{
	bool rearm = false;
	int rc = -ENODEV;

	stop_monitor();
	down_write(&vlink.io_rwsem);
	if (ep == vlink.pdev) {
		invalidate_io();
		rc = quiesce_and_isolate(ep, vlink.vlink_mmio, vlink.dbi_mmio, false);
		vlink.pm_quiesced = !rc;
		rearm = !!rc;
	} else if (vlink.pdev && !vlink.pm_quiesced) {
		rearm = true;
	}
	up_write(&vlink.io_rwsem);
	if (rearm)
		start_monitor();
	return rc;
}

/* Called with io_rwsem exclusively held. Handles both autonomous M4 restarts
 * (waiting at START_CLOCK_CONFIG even when no userspace process is open) and
 * surviving PM-suspended peers (QUIESCED with retained RESET_PENDING ->
 * PARK_REQ -> RTX re-init -> PARKED -> fresh epoch + first OM).
 */
static int recover_session(void)
{
	void __iomem *region = vlink.vlink_mmio;
	la9310_vlink_ctrl_t __iomem *c = ctrl(region);
	void __iomem *ccsr = vlink.la9310_dev->mem_regions[LA9310_MEM_REGION_CCSR].vaddr;
	u32 __iomem *handshake = boot_handshake(ccsr);
	u32 stage, state, msi;
	int rc;

	if (pci_channel_offline(vlink.pdev))
		return -ENODEV;
	stage = ioread32(handshake);
	if (stage == LA9310_HOST_START_CLOCK_CONFIG) {
		/* Prevent the restarting M4 from accepting the abandoned epoch. */
		write_flush(0, &c->host_epoch);
		write_flush(0, &c->host_flags);
		write_flush(LA9310_HOST_COMPLETE_CLOCK_CONFIG, handshake);
		stage = LA9310_HOST_COMPLETE_CLOCK_CONFIG;
	}
	if (stage == LA9310_HOST_COMPLETE_CLOCK_CONFIG) {
		rc = wait_strict_ready(region, handshake, phase_deadline(2000));
		if (rc)
			return rc;
	} else if (stage != LA9310_HOST_START_DRIVER_INIT) {
		return -ENODEV;
	}
	if (!layout_ok(region) ||
	    isolate_ep(vlink.pdev, vlink.dbi_mmio) || msi_status(vlink.pdev, &msi) || msi)
		return -EIO;
	state = ioread32(&c->m4_state);
	if (state == LA9310_VLINK_STATE_QUIESCED) {
		ktime_t deadline = phase_deadline(2000);

		write_flush(0, &c->host_epoch);
		write_flush(LA9310_VLINK_HOST_FLAG_PARK_REQ, &c->host_flags);
		while (ioread32(&c->m4_state) != LA9310_VLINK_STATE_PARKED) {
			if (ioread32(&c->m4_state) == LA9310_VLINK_STATE_FAULT)
				return -EIO;
			if (ktime_get_boottime() >= deadline)
				return -ETIMEDOUT;
			usleep_range(500, 1000);
		}
	} else if (ioread32(&c->host_flags) & LA9310_VLINK_HOST_FLAG_RESET_PENDING) {
		return -EIO;
	}
	if (!required_flags(ioread32(&c->m4_flags)))
		return -EIO;
	return start_session(region, vlink.pdev);
}

/* Driver-owned peer supervisor: detects autonomous M4 restarts and peer loss
 * without relying on timely userspace open(), retires old handles promptly,
 * completes clock handshake + fresh epoch + first OM, and retries an ACTIVE
 * peer after a late first-OM timeout with bounded backoff. Healthy polls only
 * take a non-blocking read lock and never acquire g_maint_mutex, avoiding
 * spurious -EBUSY on concurrent vlink_open().
 */
static void vlink_monitor_work_fn(struct work_struct *work)
{
	bool need_recover = false;
	bool keep_running = false;
	unsigned int delay_ms = VLINK_MONITOR_POLL_MS;
	int rc;

	if (!atomic_read(&vlink.monitor_enabled))
		return;
	if (!down_read_trylock(&vlink.io_rwsem))
		goto reschedule;

	if (vlink.pdev && vlink.vlink_mmio && !vlink.pm_quiesced && !vlink.quarantined_scratch) {
		keep_running = true;
		if (vlink.online) {
			if (!session_ok(vlink.active_epoch))
				need_recover = true;
		} else if (!pci_channel_offline(vlink.pdev)) {
			void __iomem *ccsr =
				vlink.la9310_dev->mem_regions[LA9310_MEM_REGION_CCSR].vaddr;
			u32 stage = ioread32(boot_handshake(ccsr));
			u32 state = ioread32(&ctrl(vlink.vlink_mmio)->m4_state);

			if (stage == LA9310_HOST_START_CLOCK_CONFIG ||
			    stage == LA9310_HOST_COMPLETE_CLOCK_CONFIG) {
				need_recover = true;
			} else if (stage == LA9310_HOST_START_DRIVER_INIT &&
				   (state == LA9310_VLINK_STATE_STRICT_READY ||
				    state == LA9310_VLINK_STATE_PARKED ||
				    state == LA9310_VLINK_STATE_QUIESCED ||
				    state == LA9310_VLINK_STATE_ACTIVE) &&
				   READ_ONCE(vlink.recover_retries) <
				   VLINK_MONITOR_MAX_ACTIVE_RETRIES) {
				need_recover = true;
			}
		}
	}
	up_read(&vlink.io_rwsem);

	if (need_recover) {
		if (!mutex_trylock(&g_maint_mutex))
			goto reschedule;
		down_write(&vlink.io_rwsem);
		if (vlink.pdev && vlink.vlink_mmio && !vlink.pm_quiesced &&
		    !vlink.quarantined_scratch) {
			void __iomem *ccsr =
				vlink.la9310_dev->mem_regions[LA9310_MEM_REGION_CCSR].vaddr;
			u32 stage = ioread32(boot_handshake(ccsr));

			if (stage == LA9310_HOST_START_CLOCK_CONFIG ||
			    stage == LA9310_HOST_COMPLETE_CLOCK_CONFIG)
				WRITE_ONCE(vlink.recover_retries, 0);

			if (vlink.online) {
				if (!session_ok(vlink.active_epoch))
					invalidate_io();
				else {
					WRITE_ONCE(vlink.recover_retries, 0);
					goto unlock_write;
				}
			}
			rc = recover_session();
			if (rc) {
				latch_peer_loss();
				if (vlink.recover_retries < VLINK_MONITOR_MAX_ACTIVE_RETRIES)
					WRITE_ONCE(vlink.recover_retries,
						   vlink.recover_retries + 1);
				delay_ms = VLINK_MONITOR_RETRY_BACKOFF_MS;
			} else {
				WRITE_ONCE(vlink.recover_retries, 0);
			}
		}
unlock_write:
		up_write(&vlink.io_rwsem);
		mutex_unlock(&g_maint_mutex);
	}

	if (!keep_running)
		return;
reschedule:
	if (atomic_read(&vlink.monitor_enabled))
		schedule_delayed_work(&vlink.monitor_work, msecs_to_jiffies(delay_ms));
}

int la9310_vlink_resume(struct pci_dev *ep)
{
	bool arm_monitor = false;
	int rc = 0;

	down_write(&vlink.io_rwsem);
	if (ep == vlink.pdev) {
		arm_monitor = true;
		vlink.pm_quiesced = false;
		vlink.peer_lost = true;
		WRITE_ONCE(vlink.recover_retries, 0);
		rc = recover_session();
		if (rc)
			dev_err(&ep->dev, "Vlink recovery failed after resume (error %d)\n", rc);
	}
	up_write(&vlink.io_rwsem);
	if (arm_monitor)
		start_monitor();
	return rc;
}

void la9310_vlink_remove(struct la9310_dev *dev)
{
	stop_monitor();
	down_write(&vlink.io_rwsem);
	invalidate_io();
	vlink.vlink_mmio = NULL;
	vlink.dbi_mmio = NULL;
	vlink.pdev = NULL;
	vlink.la9310_dev = NULL;
	up_write(&vlink.io_rwsem);
}

static int vlink_open(struct inode *inode, struct file *file)
{
	struct la9310_vlink_fh *fh = kzalloc(sizeof(*fh), GFP_KERNEL);
	int rc = 0;

	if (!fh)
		return -ENOMEM;
	mutex_init(&fh->rx_mutex);
	mutex_init(&fh->tx_mutex);
	if (!mutex_trylock(&g_maint_mutex)) {
		kfree(fh);
		return -EBUSY;
	}
	down_write(&vlink.io_rwsem);
	if (!vlink.pdev || !vlink.vlink_mmio || vlink.quarantined_scratch || vlink.pm_quiesced) {
		rc = -ENODEV;
		goto out;
	}
	if (vlink.online)
		session_ok(vlink.active_epoch);
	spin_lock_bh(&vlink.owner_lock);
	if (vlink.online && vlink.owner_fh && vlink.owner_epoch == vlink.active_epoch)
		rc = -EBUSY;
	spin_unlock_bh(&vlink.owner_lock);
	if (rc)
		goto out;
	if (!vlink.online || vlink.peer_lost || READ_ONCE(vlink.session_dirty)) {
		rc = recover_session();
		if (rc)
			goto lost;
	}
	fh->epoch = vlink.active_epoch;
	spin_lock_bh(&vlink.owner_lock);
	vlink.owner_fh = fh;
	vlink.owner_epoch = fh->epoch;
	spin_unlock_bh(&vlink.owner_lock);
	file->private_data = fh;
	goto out;
lost:
	latch_peer_loss();
	vlink.peer_lost = true;
out:
	up_write(&vlink.io_rwsem);
	mutex_unlock(&g_maint_mutex);
	if (rc)
		kfree(fh);
	return rc ? rc : stream_open(inode, file);
}

static int vlink_release(struct inode *inode, struct file *file)
{
	struct la9310_vlink_fh *fh = file->private_data;

	spin_lock_bh(&vlink.owner_lock);
	if (vlink.owner_fh == fh)
		vlink.owner_fh = NULL;
	spin_unlock_bh(&vlink.owner_lock);
	kfree(fh);
	return 0;
}

static int deny_mmap(struct file *file, struct vm_area_struct *vma)
{
	return -EPERM;
}

/* wait_event checks this both before and after enqueueing. Arming after
 * enqueue closes the race where the last timer callback saw an empty queue.
 */
static bool tick_or_invalidation(int seq)
{
	arm_poll_timer();
	return seq != atomic_read(&vlink.wake_seq);
}

/* A blocking down_read after a successful epoch check can race invalidation
 * and queue behind a whole firmware boot. Wait on the invalidation queue
 * instead. The periodic wake also retries ordinary short lock contention.
 */
static int lock_live_io(u32 epoch, bool exclusive)
{
	int seq, rc;

	for (;;) {
		seq = atomic_read(&vlink.wake_seq);
		if (!published(epoch))
			return -EIO;
		if (exclusive ? down_write_trylock(&vlink.io_rwsem) :
				down_read_trylock(&vlink.io_rwsem))
			return 0;
		rc = wait_event_interruptible(vlink.wq, !published(epoch) ||
					      tick_or_invalidation(seq));
		if (rc)
			return rc;
	}
}

/* Returns holding the read lock on success and releases it before sleeping. */
static int wait_for_ring(struct file *file, bool tx, u32 *idx, size_t count)
{
	struct la9310_vlink_fh *fh = file->private_data;
	int available, seq, rc;

	for (;;) {
		rc = lock_live_io(fh->epoch, false);
		if (rc)
			return rc;
		if (!session_ok(fh->epoch)) {
			up_read(&vlink.io_rwsem);
			return -EIO;
		}
		available = ring_available(vlink.vlink_mmio, tx, idx);
		if (available >= 0 && (available || !count))
			return min_t(size_t, available, count);
		if (available < 0)
			latch_peer_loss();
		seq = atomic_read(&vlink.wake_seq);
		up_read(&vlink.io_rwsem);
		if (available < 0)
			return available;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		rc = wait_event_interruptible(vlink.wq, !published(fh->epoch) ||
					      tick_or_invalidation(seq));
		if (rc)
			return rc;
	}
}

static int lock_direction(struct file *file, struct mutex *lock)
{
	struct la9310_vlink_fh *fh = file->private_data;
	int rc;

	for (;;) {
		if (!published(fh->epoch))
			return -EIO;
		if (mutex_trylock(lock))
			return 0;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		rc = wait_event_interruptible(vlink.wq, !published(fh->epoch) ||
					      !mutex_is_locked(lock));
		if (rc)
			return rc;
	}
}

static bool begin_stream_io(struct la9310_vlink_fh *fh)
{
	bool live;

	spin_lock_bh(&vlink.owner_lock);
	live = published(fh->epoch) && vlink.owner_fh == fh;
	if (live)
		WRITE_ONCE(vlink.session_dirty, true);
	spin_unlock_bh(&vlink.owner_lock);
	return live;
}

static ssize_t vlink_read(struct file *file, char __user *dst, size_t count, loff_t *pos)
{
	struct la9310_vlink_fh *fh = file->private_data;
	u8 bounce[LA9310_VLINK_RING_SIZE];
	u32 idx;
	int n, rc;
	size_t copied;

	if (!begin_stream_io(fh))
		return -EIO;
	n = lock_direction(file, &fh->rx_mutex);
	if (n)
		return n;
	n = wait_for_ring(file, false, &idx, count);
	if (n < 0)
		goto out;
	copy_ring(vlink.vlink_mmio, false, idx, bounce, n);
	up_read(&vlink.io_rwsem);
	copied = n - copy_to_user(dst, bounce, n);
	/* Commit only copied bytes, and never publish to a replacement epoch. */
	rc = lock_live_io(fh->epoch, false);
	if (rc) {
		n = rc;
		goto out;
	}
	if (!session_ok(fh->epoch)) {
		n = -EIO;
	} else if (copied) {
		advance_ring(vlink.vlink_mmio, false, idx, copied);
		n = copied;
	} else if (n) {
		n = -EFAULT;
	}
	up_read(&vlink.io_rwsem);
out:
	mutex_unlock(&fh->rx_mutex);
	wake_io();
	return n;
}

static ssize_t vlink_write(struct file *file, const char __user *src, size_t count, loff_t *pos)
{
	struct la9310_vlink_fh *fh = file->private_data;
	u8 bounce[LA9310_VLINK_RING_SIZE];
	size_t len = min(count, sizeof(bounce));
	u32 idx;
	int n;

	if (!begin_stream_io(fh))
		return -EIO;
	if (copy_from_user(bounce, src, len))
		return -EFAULT;
	n = lock_direction(file, &fh->tx_mutex);
	if (n)
		return n;
	n = wait_for_ring(file, true, &idx, len);
	if (n >= 0) {
		if (n) {
			copy_ring(vlink.vlink_mmio, true, idx, bounce, n);
			advance_ring(vlink.vlink_mmio, true, idx, n);
		}
		up_read(&vlink.io_rwsem);
	}
	mutex_unlock(&fh->tx_mutex);
	wake_io();
	return n;
}

static __poll_t vlink_poll(struct file *file, poll_table *wait)
{
	struct la9310_vlink_fh *fh = file->private_data;
	__poll_t mask = EPOLLERR | EPOLLHUP;
	int rx, tx;
	u32 idx;

	poll_wait(file, &vlink.wq, wait);
	if (lock_live_io(fh->epoch, false))
		return mask;
	if (!session_ok(fh->epoch))
		goto out;
	rx = ring_available(vlink.vlink_mmio, false, &idx);
	tx = ring_available(vlink.vlink_mmio, true, &idx);
	if (rx < 0 || tx < 0) {
		latch_peer_loss();
		goto out;
	}
	mask = 0;
	if (rx)
		mask |= EPOLLIN | EPOLLRDNORM;
	if (tx)
		mask |= EPOLLOUT | EPOLLWRNORM;
	arm_poll_timer();
out:
	up_read(&vlink.io_rwsem);
	return mask;
}

/* io_rwsem must be write-locked for the shared iATU viewport. */
static int snapshot(struct la9310_vlink_status *s)
{
	la9310_vlink_ctrl_t __iomem *c;
	int tx, rx;
	u16 cmd;
	u32 idx;

	memset(s, 0, sizeof(*s));
	s->struct_size = sizeof(*s);
	s->online = session_ok(vlink.active_epoch);
	s->epoch = vlink.active_epoch;
	s->last_load_ms = vlink.last_load_ms;
	s->scratch_bytes = vlink.scratch_bytes;
	if (!s->online)
		return 0;
	s->iqflood_bytes = vlink.la9310_dev->dma_info.iqflood_buf.size;
	c = ctrl(vlink.vlink_mmio);
	s->m4_state = ioread32(&c->m4_state);
	s->m4_proto_ver = ioread32(&c->m4_proto_ver);
	s->m4_flags = ioread32(&c->m4_flags);
	if (!required_flags(s->m4_flags)) {
		latch_peer_loss();
		s->online = 0;
		return -EIO;
	}
	s->host_flags = ioread32(&c->host_flags);
	s->m4_uptime_ms = ioread32(&c->m4_uptime_ms);
	s->m4_rx_drops = ioread32(&c->m4_rx_drops);
	s->sentinels_ok = sentinels_ok(vlink.vlink_mmio);
	s->outbound_active_mask = outbound_mask(vlink.dbi_mmio);
	if (pci_read_config_word(vlink.pdev, PCI_COMMAND, &cmd))
		return -EIO;
	s->bus_master_enabled = !!(cmd & PCI_COMMAND_MASTER);
	tx = ring_available(vlink.vlink_mmio, true, &idx);
	rx = ring_available(vlink.vlink_mmio, false, &idx);
	if (tx < 0 || rx < 0)
		return -EIO;
	s->h2m_used = LA9310_VLINK_RING_USABLE - tx;
	s->m2h_used = rx;
	return msi_status(vlink.pdev, &s->msi_enabled);
}

static long get_status(void __user *arg, struct la9310_vlink_fh *fh)
{
	struct la9310_vlink_status s;
	u32 size;
	int rc;

	if (get_user(size, (u32 __user *)arg))
		return -EFAULT;
	if (size && size != sizeof(s))
		return -EINVAL;
	if (fh) {
		rc = lock_live_io(fh->epoch, true);
		if (rc)
			return rc;
	} else {
		down_write(&vlink.io_rwsem);
	}
	if (fh && !published(fh->epoch))
		rc = -EIO;
	else {
		rc = snapshot(&s);
		if (fh && !s.online)
			rc = -EIO;
	}
	up_write(&vlink.io_rwsem);
	if (!rc && copy_to_user(arg, &s, sizeof(s)))
		rc = -EFAULT;
	return rc;
}

static long vlink_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct la9310_vlink_fh *fh = file->private_data;

	if (!published(fh->epoch))
		return -EIO;
	if (cmd != LA9310_VLINK_IOCTL_GET_STATUS)
		return -ENOTTY;
	return get_status((void __user *)arg, file->private_data);
}

static const struct file_operations la9310_vlink_fops = {
	.owner = THIS_MODULE,
	.open = vlink_open,
	.release = vlink_release,
	.read = vlink_read,
	.write = vlink_write,
	.poll = vlink_poll,
	.mmap = deny_mmap,
	.unlocked_ioctl = vlink_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = no_llseek,
};


static int validate_request(const struct la9310_maint_reload_req *req)
{
	if (req->flags & ~(LA9310_MAINT_FLAG_NONBLOCK | LA9310_MAINT_FLAG_FORCE_RESET) ||
	    !memchr(req->fw_name, '\0', sizeof(req->fw_name)) ||
	    strchr(req->fw_name, '/') || strstr(req->fw_name, ".."))
		return -EINVAL;
	return 0;
}

/* Failed probes release their BARs. Map the DBI window again to verify
 * isolation before removing an enumerated, unbound endpoint.
 */
static int isolate_unbound_ep(struct pci_dev *ep, bool force_reset)
{
	void __iomem *ccsr, *tcmu, *dbi;
	int rc;

	if (ep->dev.driver || pci_resource_len(ep, LA9310_MEM_REGION_CCSR) <
	    PCIE_RHOM_DBI_BASE + PCIE_ATU_UPPER_TARGET + sizeof(u32) ||
	    pci_resource_len(ep, LA9310_MEM_REGION_TCMU) < SZ_64K)
		return -EBUSY;
	rc = pci_enable_device_mem(ep);
	if (rc)
		return rc;
	ccsr = pci_iomap(ep, LA9310_MEM_REGION_CCSR, 0);
	tcmu = pci_iomap(ep, LA9310_MEM_REGION_TCMU, SZ_64K);
	rc = -EIO;
	if (ccsr && tcmu && !pci_channel_offline(ep)) {
		dbi = ccsr + PCIE_RHOM_DBI_BASE;
		if (bootrom_waiting(ccsr, tcmu) && !layout_ok(tcmu + LA9310_VLINK_TCMU_OFFSET))
			rc = isolate_ep(ep, dbi);
		else
			rc = quiesce_and_isolate(ep, tcmu + LA9310_VLINK_TCMU_OFFSET,
						 dbi, force_reset);
	}
	if (tcmu)
		pci_iounmap(ep, tcmu);
	if (ccsr)
		pci_iounmap(ep, ccsr);
	pci_disable_device(ep);
	return rc;
}

/* On the validation kernel (5.15.71-rt51), pci-imx6.c exposes root-only
 * pcie_dis outside EP driver locking. While la9310shiva is loaded,
 * /dev/la9310_maint0 is the sole authorized runtime reset interface.
 */
static int reset_controller(bool force_reset)
{
	struct device *rc_dev;
	struct pci_dev *ep;
	const struct dev_pm_ops *pm;
	int rc = -EOPNOTSUPP;

	down_read(&vlink.io_rwsem);
	rc_dev = get_device(vlink.rc_dev);
	up_read(&vlink.io_rwsem);
	if (!rc_dev)
		return rc;

	device_lock(rc_dev);
	if (!of_device_is_compatible(rc_dev->of_node, "fsl,imx8mp-pcie") ||
	    (!gpio_is_valid(of_get_named_gpio(rc_dev->of_node, "reset-gpio", 0)) &&
	     !gpio_is_valid(of_get_named_gpio(rc_dev->of_node, "reset-gpios", 0))) ||
	    !rc_dev->driver || !rc_dev->driver->pm)
		goto unlock_device;
	pm = rc_dev->driver->pm;
	if (!pm->suspend_noirq || !pm->resume_noirq)
		goto unlock_device;

	pci_lock_rescan_remove();
	ep = pci_get_domain_bus_and_slot(vlink.domain, vlink.busnr, vlink.devfn);
	if (ep) {
		if (pci_find_host_bridge(ep->bus)->dev.parent != rc_dev ||
		    ep->vendor != PCI_VENDOR_ID_FREESCALE ||
		    (ep->device != PCI_DEVICE_ID_LA9310 &&
		     ep->device != PCI_DEVICE_ID_LA9310_DISABLE_CIP)) {
			rc = -ENODEV;
			goto put_ep;
		}
		device_lock(&ep->dev);
	}
	down_write(&vlink.io_rwsem);
	if (vlink.rc_dev != rc_dev || (vlink.pdev && vlink.pdev != ep)) {
		rc = -ENODEV;
	} else if (ktime_get_boottime() >= vlink.reload_deadline) {
		rc = -ETIMEDOUT;
	} else if (vlink.pdev) {
		invalidate_io();
		rc = quiesce_and_isolate(ep, vlink.vlink_mmio, vlink.dbi_mmio, force_reset);
	} else {
		invalidate_io();
		rc = ep ? isolate_unbound_ep(ep, force_reset) : 0;
	}
	up_write(&vlink.io_rwsem);
	if (ep)
		device_unlock(&ep->dev);
	if (rc)
		goto put_ep;
	if (ep) {
		/* remove invokes our driver, which acquires io_rwsem itself. */
		pci_stop_and_remove_bus_device(ep);
		pci_dev_put(ep);
	}
	ep = pci_get_domain_bus_and_slot(vlink.domain, vlink.busnr, vlink.devfn);
	if (ep) {
		rc = -EBUSY;
		goto put_ep;
	}
	rc = pm->suspend_noirq(rc_dev);
	if (rc)
		goto put_ep;
	/* Allow at least 1 ms with the link held down. The i.MX8MP resume
	 * callback then pulses the board's reset GPIO before starting LTSSM.
	 */
	usleep_range(1000, 2000);
	rc = pm->resume_noirq(rc_dev);
	if (!rc) {
		down_write(&vlink.io_rwsem);
		/* Fresh enumeration must still prove both DMA gates reset. */
		vlink.quarantine_probe_attempted = false;
		vlink.allow_reprobe = true;
		vlink.last_probe_rc = -ENODEV;
		up_write(&vlink.io_rwsem);
	}
put_ep:
	pci_dev_put(ep);
	pci_unlock_rescan_remove();
unlock_device:
	device_unlock(rc_dev);
	put_device(rc_dev);
	return rc;
}

static int rescan_endpoint(ktime_t deadline)
{
	struct pci_bus *bus;
	unsigned int attempt;
	int rc = -ENODEV;

	for (attempt = 0; attempt < 10; attempt++) {
		if (ktime_get_boottime() >= deadline)
			return -ETIMEDOUT;
		pci_lock_rescan_remove();
		down_read(&vlink.io_rwsem);
		bus = vlink.root_bus;
		if (bus && device_is_registered(&bus->dev))
			get_device(&bus->dev);
		else
			bus = NULL;
		up_read(&vlink.io_rwsem);
		if (bus) {
			pci_rescan_bus(bus);
			put_device(&bus->dev);
		}
		pci_unlock_rescan_remove();

		down_read(&vlink.io_rwsem);
		rc = atomic_read(&vlink.pub_online) ? 0 : vlink.last_probe_rc ?: -ENODEV;
		up_read(&vlink.io_rwsem);
		if (rc != -ENODEV)
			break;
		if (attempt < 9) {
			s64 delay_us = min_t(s64, 20000,
					     ktime_us_delta(deadline, ktime_get_boottime()));

			if (delay_us <= 0)
				return -ETIMEDOUT;
			usleep_range(delay_us, delay_us + 100);
		}
	}
	return ktime_get_boottime() >= deadline ? -ETIMEDOUT : rc;
}

static long maint_reload(void __user *arg)
{
	struct la9310_maint_reload_req req;
	struct la9310_vlink_status s;
	const struct firmware *fw = NULL;
	struct device *dev;
	const char *name;
	ktime_t start, deadline;
	int rc, status_rc;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	rc = validate_request(&req);
	if (rc)
		return rc;
	if (req.flags & LA9310_MAINT_FLAG_NONBLOCK) {
		if (!mutex_trylock(&g_maint_mutex))
			return -EBUSY;
	} else {
		rc = mutex_lock_interruptible(&g_maint_mutex);
		if (rc)
			return rc;
	}
	start = ktime_get_boottime();
	deadline = ktime_add_ms(start, req.timeout_ms ?: 4000);
	lock_system_sleep();
	mutex_lock(&fw_mutex);
	down_read(&vlink.io_rwsem);
	dev = get_device(vlink.rc_dev);
	up_read(&vlink.io_rwsem);
	name = req.fw_name[0] ? req.fw_name : vlink.current_fw;
	rc = dev ? load_image(dev, name, &fw) : -ENODEV;
	put_device(dev);
	if (rc) {
		mutex_unlock(&fw_mutex);
		goto unlock_sleep;
	}
	strscpy(vlink.pending_fw_name, name, sizeof(vlink.pending_fw_name));
	vlink.preloaded_fw = fw;
	down_write(&vlink.io_rwsem);
	vlink.reload_deadline = deadline;
	up_write(&vlink.io_rwsem);
	mutex_unlock(&fw_mutex);
	stop_monitor();
	rc = reset_controller(req.flags & LA9310_MAINT_FLAG_FORCE_RESET);
	if (!rc)
		rc = rescan_endpoint(deadline);
	mutex_lock(&fw_mutex);
	down_write(&vlink.io_rwsem);
	vlink.allow_reprobe = false;
	vlink.preloaded_fw = NULL;
	vlink.reload_deadline = 0;
	status_rc = snapshot(&s);
	if (!rc && (status_rc || !s.online || !required_flags(s.m4_flags) ||
		    !s.sentinels_ok || s.outbound_active_mask ||
		    s.bus_master_enabled || s.msi_enabled || s.scratch_bytes || s.iqflood_bytes)) {
		invalidate_io();
		if (vlink.pdev && isolate_ep(vlink.pdev, vlink.dbi_mmio))
			dev_err(&vlink.pdev->dev, "Isolation failed after reload verification\n");
		rc = -EIO;
	}
	if (!rc)
		strscpy(vlink.current_fw, vlink.pending_fw_name, sizeof(vlink.current_fw));
	vlink.pending_fw_name[0] = '\0';
	req.new_epoch = s.epoch;
	req.load_ms = rc ? 0 : s.last_load_ms;
	req.outbound_active_mask = s.outbound_active_mask;
	req.bus_master_enabled = s.bus_master_enabled;
	req.msi_enabled = s.msi_enabled;
	req.sentinels_ok = s.sentinels_ok;
	status_rc = (vlink.pdev && !vlink.pm_quiesced) ? 1 : 0;
	up_write(&vlink.io_rwsem);
	mutex_unlock(&fw_mutex);
	release_firmware(fw);
	if (status_rc)
		start_monitor();
unlock_sleep:
	unlock_system_sleep();
	req.total_ms = ktime_ms_delta(ktime_get_boottime(), start);
	mutex_unlock(&g_maint_mutex);
	if (copy_to_user(arg, &req, sizeof(req)))
		return -EFAULT;
	return rc;
}

static int maint_open(struct inode *inode, struct file *file)
{
	return capable(CAP_SYS_ADMIN) ? nonseekable_open(inode, file) : -EPERM;
}

static long maint_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case LA9310_MAINT_IOCTL_GET_STATUS:
		return get_status((void __user *)arg, NULL);
	case LA9310_MAINT_IOCTL_RELOAD:
		return maint_reload((void __user *)arg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations la9310_maint_fops = {
	.owner = THIS_MODULE,
	.open = maint_open,
	.mmap = deny_mmap,
	.unlocked_ioctl = maint_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = no_llseek,
};

static struct miscdevice vlink_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "la9310_vlink0",
	.fops = &la9310_vlink_fops,
};

static ssize_t rf_quiesce_ack_count_show(struct device *dev, struct device_attribute *attr,
					 char *buf)
{
	return sysfs_emit(buf, "%u\n", READ_ONCE(vlink.rf_quiesce_ack_count));
}
static DEVICE_ATTR_RO(rf_quiesce_ack_count);

static ssize_t mod_instance_id_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%llu\n", vlink.mod_instance_id);
}
static DEVICE_ATTR_RO(mod_instance_id);

static struct attribute *maint_attrs[] = {
	&dev_attr_rf_quiesce_ack_count.attr,
	&dev_attr_mod_instance_id.attr,
	NULL,
};
ATTRIBUTE_GROUPS(maint);

static struct miscdevice maint_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "la9310_maint0",
	.fops = &la9310_maint_fops,
	.groups = maint_groups,
	.mode = 0600,
};

int la9310_vlink_mod_init(void)
{
	int rc;

	vlink.mod_instance_id = ktime_get_boottime_ns();
	init_rwsem(&vlink.io_rwsem);
	spin_lock_init(&vlink.owner_lock);
	init_waitqueue_head(&vlink.wq);
	timer_setup(&vlink.poll_timer, poll_tick, 0);
	INIT_DELAYED_WORK(&vlink.monitor_work, vlink_monitor_work_fn);
	atomic_set(&vlink.monitor_enabled, 0);
	vlink.last_probe_rc = -ENODEV;
	strscpy(vlink.current_fw, !strcmp(firmware_name, FIRMWARE_RTOS) ?
		STRICT_FIRMWARE : firmware_name, sizeof(vlink.current_fw));
	rc = misc_register(&vlink_misc);
	if (rc)
		return rc;
	rc = misc_register(&maint_misc);
	if (rc)
		misc_deregister(&vlink_misc);
	return rc;
}

void la9310_vlink_mod_exit(void)
{
	misc_deregister(&maint_misc);
	misc_deregister(&vlink_misc);
	stop_monitor();
	if (vlink.quarantined_scratch)
		pr_crit("LA9310: retaining quarantined ROM DMA scratch and PCI reference at exit\n");
	del_timer_sync(&vlink.poll_timer);
	if (vlink.root_bus)
		put_device(&vlink.root_bus->dev);
	put_device(vlink.rc_dev);
}
