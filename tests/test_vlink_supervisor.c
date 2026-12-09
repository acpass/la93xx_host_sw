/*
 * Host-side integration test compiling the UNMODIFIED production la9310_vlink.c
 * against the UNMODIFIED production M4 runtime (m4_link_pcie_vlink.c,
 * m4_proto_core.c, m4_om_agent.c, m4_rtx_ctrl.c) over a shared MMIO window.
 *
 * Verifies all B4 autonomous-restart & supervisor invariants:
 *   1. Healthy periodic monitor polls NEVER touch g_maint_mutex and cause ZERO
 *      spurious -EBUSY errors on concurrent vlink_open().
 *   2. Independent autonomous M4 restart with ZERO userspace stream open:
 *      supervisor retires old epoch, completes START_CLOCK_CONFIG ->
 *      COMPLETE_CLOCK_CONFIG -> STRICT_READY -> fresh epoch + verified first OM,
 *      and publishes online=1 BEFORE any new open(); old handle returns -EIO;
 *      replacement handle exchanges fresh OM + M4X->M4R transform.
 *   3. Independent autonomous M4 restart WITH late first-OM timeout:
 *      leaves M4 ACTIVE while Host stays offline (online=0, never publishes
 *      without verified OM), then subsequent supervisor poll retries bounded
 *      2-phase PARK_REQ -> PARKED -> fresh epoch + verified first OM and brings
 *      peer online BEFORE any userspace open(); old handle remains -EIO.
 *   4. Bounded retry cap on permanently wedged ACTIVE peer, reset immediately
 *      on a fresh START_CLOCK_CONFIG autonomous restart.
 *   5. Retained-state PM suspend/resume (la9310_vlink_quiesce_and_invalidate ->
 *      la9310_vlink_resume) recovers QUIESCED -> PARK_REQ -> RTX re-init ->
 *      PARKED -> ACTIVE -> verified first OM, retiring old handle (-EIO).
 */

#include "kshim_all.h"
#include "la9310_base.h"

_Atomic unsigned int g_kshim_maint_lock_calls = 0;
struct mutex *g_kshim_watched_maint_mutex = NULL;
_Atomic int64_t g_kshim_time_scale = 1;
struct pci_host_bridge g_kshim_bridge;
struct timer_list *g_kshim_timer = NULL;

#include "../kernel_driver/la9310shiva/la9310_vlink.c"

#include "m4_link_transport.h"
#include "m4_om_agent.h"
#include "m4_proto_core.h"
#include "m4_rtx_ctrl.h"
#include "m4_vspa_phy_bridge.h"

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

typedef struct {
    uint8_t ccsr[VSPA_CCSR_OFFSET + 0x1000];
    uint8_t tcmu[0x800000];
    struct device rc;
    struct device_node node;
    struct device_driver driver;
    struct dev_pm_ops pm;
    u8 pram[0x8000], ipram[0x800];
    unsigned int resets, transfers, scratch_frees;
    u32 dma_failure;
    unsigned dma_aborts;
    bool complete_with_error, phy_running, loopback;
    bool enumerated, rom_boot;
    u32 phy_version;
    m4_vspa_phy_bridge_t bridge;
    m4_vspa_hw_quiesce_snap_t regs;
    unsigned armed_avi_resets;
    uint32_t reply_msb, reply_lsb;
    bool reply_ready;
    uint8_t loaded_m4_tag, loaded_phy_tag;
    u8 *scratch;
    struct pci_bus bus;
    struct pci_dev pdev;
    struct la9310_dev dev;

    m4_vlink_adapter_t vlink_ad;
    m4_proto_ctx_t proto;
    m4_om_agent_t om;
    m4_rtx_ctrl_t rtx;
    m4_rtx_hw_ops_t rtx_ops;

    _Atomic int stop;
    _Atomic int req_restart;
    _Atomic int drop_om_count;
    _Atomic int wedge_active;
    _Atomic int rtx_init_count;
    _Atomic int rtx_quiesce_count;
    _Atomic int restart_count;
    _Atomic uint32_t uptime_ms;
    pthread_t thr;
} sim_env_t;

static sim_env_t *sim;

_Static_assert(sizeof(struct la9310_vlink_status) == 72, "status ABI");
_Static_assert(sizeof(struct la9310_maint_reload_req) == 136, "legacy reload ABI");
_Static_assert(sizeof(struct la9310_maint_reload_ex_req) == 256, "extended reload ABI");
_Static_assert(offsetof(struct la9310_maint_reload_ex_req, new_epoch) == 212, "reload outputs");

struct test_eld {
    Elf32_Ehdr eh;
    Elf32_Phdr ph[5];
    Elf32_Shdr sh[7];
    char names[128];
    u8 data[3][32];
};
static struct test_eld good, bad;
static struct firmware good_fw = {sizeof(good), (const u8 *)&good};
static struct firmware bad_fw = {sizeof(bad), (const u8 *)&bad};
static const u8 m4_bytes[] = "test strict image";
static const struct firmware m4_fw = {sizeof(m4_bytes), m4_bytes};

static void make_eld(struct test_eld *elf, u8 version) {
    static const char names[] = "\0.shstrtab\0.vpram\0.vdram\0.idram\0memory_stack_and_heap\0.ipram\0.mw_info"
                                "\0.vpram_overlay\0.IQ_data_ovl_ddr\0.DdR";
    Elf32_Ehdr *h = &elf->eh;
    memset(elf, 0, sizeof(*elf));
    memcpy(elf->names, names, sizeof(names));
    memcpy(h->e_ident, ELFMAG, SELFMAG);
    h->e_ident[EI_CLASS] = ELFCLASS32;
    h->e_ident[EI_DATA] = ELFDATA2LSB;
    h->e_type = ET_EXEC;
    h->e_machine = ISCAPE_MACH_CODE;
    h->e_ehsize = sizeof(*h);
    h->e_shoff = offsetof(struct test_eld, sh);
    h->e_phoff = offsetof(struct test_eld, ph);
    h->e_shnum = ARRAY_SIZE(elf->sh);
    h->e_phnum = 4;
    h->e_shentsize = sizeof(elf->sh[0]);
    h->e_phentsize = sizeof(elf->ph[0]);
    h->e_shstrndx = 1;
    elf->sh[1] = (Elf32_Shdr){.sh_name = 1, .sh_type = SHT_STRTAB,
        .sh_offset = offsetof(struct test_eld, names), .sh_size = sizeof(names)};
    size_t name = 1 + sizeof(".shstrtab");
    for (unsigned i = 0; i < 3; i++) {
        const u32 addresses[] = {0, 0x80, 0x4000};
        u32 addr = addresses[i];
        u32 off = offsetof(struct test_eld, data) + i * 32;
        elf->sh[2+i] = (Elf32_Shdr){.sh_name = name, .sh_type = SHT_PROGBITS,
            .sh_flags = SHF_ALLOC | (i ? SHF_WRITE : SHF_EXECINSTR),
            .sh_addr = addr, .sh_offset = off, .sh_size = 17};
        elf->ph[i] = (Elf32_Phdr){.p_type = PT_LOAD, .p_offset = off, .p_vaddr = addr,
            .p_flags = PF_R | (i ? PF_W : PF_X),
            .p_paddr = addr | (i << 24), .p_filesz = 17, .p_memsz = 17};
        memset(elf->data[i], 0x40 + i, sizeof(elf->data[i]));
        name += strlen(names + name) + 1;
    }
    elf->ph[2].p_memsz = 0x1000;
    elf->ph[1].p_memsz = LA9310_VSPA_SHM_TOTAL_BYTES; /* Initialized data followed by BSS. */
    elf->ph[3] = (Elf32_Phdr){.p_type = PT_LOAD, .p_flags = PF_R | PF_W,
        .p_offset = elf->ph[2].p_offset, .p_vaddr = 0x3800, .p_paddr = 0x01003800,
        .p_memsz = 0x800};
    elf->sh[6] = (Elf32_Shdr){.sh_name = name, .sh_type = SHT_NOBITS,
        .sh_flags = SHF_ALLOC | SHF_WRITE, .sh_addr = 0x3800, .sh_offset = elf->ph[3].p_offset};
    name += sizeof("memory_stack_and_heap") + sizeof(".ipram");
    elf->sh[5] = (Elf32_Shdr){.sh_name = name, .sh_type = 0x70000003u};
    elf->data[0][0] = version;
}

/* Each successful request pins an immutable snapshot, as firmware_class does. */
#define PHY_NAME "la9310_vspa_phy.eld"
static const char ids[][16] = {"r-100-1\n", "legacy-200-2\n", "malformed"};
static const char *pinned_marker;
static char last_image_path[sizeof(RELEASE_DIR) + RELEASE_ID_MAX + FIRMWARE_NAME_SIZE];
static unsigned marker_refs;
enum publication { UNMANAGED, STABLE, MALFORMED, PUBLISH_ROLLBACK, MIGRATE, PRUNE,
                   WITHDRAW_AFTER_OPEN, WITHDRAW_AFTER_CLOSE };
static enum publication publication;
static bool marker_present, missing_member;
static unsigned generation, flips_left, marker_reads, immutable_reads[2][2], canonical_reads[2];
static struct test_eld new_eld;
static const u8 new_m4_bytes[] = "updated strict image";
static const struct firmware new_m4 = {sizeof(new_m4_bytes), new_m4_bytes};
static const struct firmware new_vspa = {sizeof(new_eld), (const u8 *)&new_eld};

static const struct firmware *lookup_image(const char *name) {
    static const char *const dirs[] = {"la9310-releases/r-100-1/", "la9310-releases/legacy-200-2/"};
    CHECK(strlen(name) < sizeof(last_image_path));
    strcpy(last_image_path, name);
    unsigned gen = generation;
    bool pinned = false;
    for (unsigned i = 0; i < ARRAY_SIZE(dirs); i++) {
        size_t len = strlen(dirs[i]);
        if (!strncmp(name, dirs[i], len)) {
            gen = i;
            name += len;
            pinned = true;
            break;
        }
    }
    bool m4 = !strcmp(name, STRICT_FIRMWARE);
    bool phy = !strcmp(name, PHY_NAME) || !strcmp(name, "la9310_vspa_phy_badver.eld");
    if (pinned)
        immutable_reads[gen][m4 || !strcmp(name, "other.bin") ? 0 : 1]++;
    else
        canonical_reads[m4 || !strcmp(name, "other.bin") ? 0 : 1]++;
    if (m4) {
        if (publication == MIGRATE && !marker_present) {
            generation = 1;
            marker_present = true;
        } else if (flips_left) {
            generation ^= 1u;
            flips_left--;
        }
        return gen ? &new_m4 : &m4_fw;
    }
    if (phy) {
        if (pinned && (missing_member || (publication == PRUNE && gen != generation)))
            return NULL;
        if (publication == PUBLISH_ROLLBACK)
            generation = 0;
        return gen ? &new_vspa : &good_fw;
    }
    if (pinned)
        return NULL;
    if (!strcmp(name, "other.bin"))
        return &m4_fw;
    if (!strcmp(name, "phy.eld"))
        return &good_fw;
    if (!strcmp(name, "bad.eld"))
        return &bad_fw;
    return NULL;
}

int request_firmware_direct(const struct firmware **fw, const char *name, struct device *d) {
    struct firmware marker;
    const struct firmware *file;
    CHECK(d);
    *fw = NULL;
    if (!strcmp(name, "la9310_release.id")) {
        marker_reads++;
        if (publication == WITHDRAW_AFTER_OPEN)
            marker_present = marker_reads == 1;
        if (publication == WITHDRAW_AFTER_CLOSE)
            marker_present = marker_reads == 2;
        if (!marker_present)
            return -ENOENT;
        if (!marker_refs)
            pinned_marker = publication == MALFORMED ? ids[2] : ids[generation];
        marker_refs++;
        marker = (struct firmware){strlen(pinned_marker), (const u8 *)pinned_marker};
        file = &marker;
    } else {
        file = lookup_image(name);
        if (!file)
            return -ENOENT;
    }
    struct firmware *snapshot = malloc(sizeof(*snapshot));
    CHECK(snapshot);
    *snapshot = *file;
    *fw = snapshot;
    return 0;
}

void release_firmware(const struct firmware *fw) {
    if (fw && fw->data == (const u8 *)pinned_marker) {
        CHECK(marker_refs);
        marker_refs--;
    }
    free((void *)fw);
}

void *dma_alloc_coherent(struct device *d, size_t sz, dma_addr_t *dma, int gfp) {
    (void)gfp;
    CHECK(d == &sim->pdev.dev && sz == SZ_256K && !sim->scratch);
    *dma = 0x1000;
    sim->scratch = malloc(sz);
    CHECK(sim->scratch);
    memset(sim->scratch, 0xaa, sz);
    return sim->scratch;
}

void dma_free_coherent(struct device *d, size_t sz, void *scratch, dma_addr_t dma) {
    CHECK(d == &sim->pdev.dev && dma == 0x1000 && scratch == sim->scratch && sz == SZ_256K);
    CHECK(!(sim->pdev.cmd_reg & PCI_COMMAND_MASTER));
    CHECK(outbound_mask(sim->ccsr + PCIE_RHOM_DBI_BASE) == 0);
    for (size_t i = 0; i < sz; i++)
        CHECK(sim->scratch[i] == 0);
    free(scratch);
    sim->scratch = NULL;
    sim->scratch_frees++;
}

/* Model the channel's command latch and W1C status at their hardware offsets. */
void iowrite32(u32 v, volatile void *p) {
    uintptr_t off = (uintptr_t)p - (uintptr_t)(sim->ccsr + VSPA_CCSR_OFFSET);
    volatile u32 *reg = p;
    if (off < 0x1000 && (off == 0xc8 || off == 0xcc || off == 0xd0 || off == 0xd8 ||
                          off == 0x14 || off == 0x18 || off == 0x10)) {
        *reg &= ~v;
        return;
    }
    if (off == 0xc0 && v == 1)
        sim->dma_aborts++;
    *reg = v;
    if (p == (void *)sim->tcmu && v == PREAMBLE)
        sim->loaded_m4_tag = sim->scratch[0];
    if (off == 0xbc) {
        const u8 *base = sim->ccsr + VSPA_CCSR_OFFSET;
        u32 lma = ioread32(base + 0xb0), count = ioread32(base + 0xb8);
        CHECK(sim->scratch && (sim->pdev.cmd_reg & PCI_COMMAND_MASTER));
        CHECK(ioread32(sim->ccsr + PCIE_RHOM_DBI_BASE + PCIE_ATU_CR2) & PCIE_ATU_ENABLE);
        CHECK(ioread32(&ctrl(sim->tcmu + LA9310_VLINK_TCMU_OFFSET)->m4_state) ==
              LA9310_VLINK_STATE_STRICT_READY);
        CHECK(ioread32(base + 0xb4) == 0xa0000000 && count && !(count & 15));
        if (v == PRAM) {
            CHECK(eld_range(sizeof(sim->pram), lma, count));
            memcpy(sim->pram + lma, sim->scratch, count);
            sim->phy_version = sim->pram[0] << 16;
            sim->loaded_phy_tag = sim->pram[1];
        } else if (v == IPPUPRAM) {
            CHECK(eld_range(sizeof(sim->ipram), lma, count));
            memcpy(sim->ipram + lma, sim->scratch, count);
        } else {
            CHECK(v == DMEM_NC && eld_range(0x8000, lma, count));
            memcpy(sim->tcmu + VSPA_VCPU_BAR2_OFFSET + lma, sim->scratch, count);
        }
        sim->transfers++;
        if (!sim->dma_failure || sim->complete_with_error)
            *(volatile u32 *)(sim->ccsr + VSPA_CCSR_OFFSET + 0xc8) |= 1;
        if (sim->dma_failure == 0xcc || sim->dma_failure == 0xd0)
            *(volatile u32 *)(sim->ccsr + VSPA_CCSR_OFFSET + sim->dma_failure) = 1;
    }
}

static int sim_phy_start(void *ctx) {
    sim_env_t *e = ctx;
    CHECK(!e->phy_running && e->phy_version);
    e->regs.vcpu_ctrl = BIT(25);
    e->regs.axislv_goen0 = BIT(1);
    e->regs.axislv_goen1 = BIT(11);
    e->regs.dma_stat_abort = BIT(1) | BIT(11);
    e->phy_running = true;
    return 0;
}

static int sim_phy_stop(void *ctx) {
    sim_env_t *e = ctx;
    e->regs = (m4_vspa_hw_quiesce_snap_t){0}; /* Abort DMA and pulse VCPU reset. */
    e->phy_running = false;
    e->reply_ready = false;
    return 0;
}

static int sim_phy_boot_mbox(void *ctx, uint32_t *msb, uint32_t *lsb, uint32_t timeout_ms) {
    sim_env_t *e = ctx;
    CHECK(e->phy_running && timeout_ms);
    *msb = LA9310_VSPA_MBOX1_BOOT_MSB;
    *lsb = e->phy_version;
    la9310_vspa_phy_meta_t meta = {.magic = LA9310_PROTO_MAGIC, .proto_version = *lsb};
    memcpy(e->tcmu + VSPA_VCPU_BAR2_OFFSET + LA9310_VSPA_SHM_META_OFF, &meta, sizeof(meta));
    return 0;
}

static int sim_set_loopback(void *ctx, int enable) {
    sim_env_t *e = ctx;
    CHECK(!enable || e->phy_running);
    e->loopback = enable;
    return 0;
}

static uint32_t sim_phy_activate(void *ctx, uint32_t host_flags, uint32_t flags) {
    sim_env_t *e = ctx;
    CHECK(!e->scratch && !vlink.scratch_bytes && !(e->pdev.cmd_reg & PCI_COMMAND_MASTER));
    CHECK(!(ioread32(e->ccsr + PCIE_RHOM_DBI_BASE + PCIE_ATU_CR2) & PCIE_ATU_ENABLE));
    return m4_rtx_ctrl_prepare_vlink_epoch(&e->rtx, host_flags, 200u, flags);
}

static int sim_rtx_init_dcs(void *ctx) {
    sim_env_t *e = (sim_env_t *)ctx;
    atomic_fetch_add(&e->rtx_init_count, 1);
    return 0;
}
static int sim_rtx_verify_vspa(void *ctx) {
    sim_env_t *e = ctx;
    return !e->phy_running && !e->loopback && m4_rtx_vspa_hw_is_quiescent(&e->regs);
}
/* Model strict init_avi's pre-scheduler stop against retained hardware. */
static int sim_rtx_init_avi(void *ctx) {
    sim_env_t *e = ctx;
    if (e->regs.vcpu_ctrl & BIT(25)) {
        CHECK(e->regs.axislv_goen0 && e->regs.axislv_goen1 && e->regs.dma_stat_abort);
        CHECK(!m4_rtx_vspa_hw_is_quiescent(&e->regs));
        e->armed_avi_resets++;
    }
    sim_set_loopback(e, 0);
    return sim_phy_stop(e);
}

static int sim_rtx_quiesce_rf(void *ctx) {
    sim_env_t *e = (sim_env_t *)ctx;
    atomic_fetch_add(&e->rtx_quiesce_count, 1);
    return 0;
}
static uint32_t sim_om_uptime(void *ctx) {
    sim_env_t *e = (sim_env_t *)ctx;
    return atomic_fetch_add(&e->uptime_ms, 5u) + 100u;
}
static int32_t sim_om_temp(void *ctx) {
    (void)ctx;
    return 42000;
}
static int sim_dmem_write(void *ctx, uint32_t off, const void *src, uint32_t len) {
    sim_env_t *e = ctx;
    CHECK(off >= LA9310_VSPA_SHM_BASE_OFF &&
          eld_range(LA9310_VSPA_SHM_BASE_OFF + LA9310_VSPA_SHM_TOTAL_BYTES, off, len));
    memcpy(e->tcmu + VSPA_VCPU_BAR2_OFFSET + off, src, len);
    return 0;
}

static int sim_dmem_read(void *ctx, uint32_t off, void *dst, uint32_t len) {
    sim_env_t *e = ctx;
    CHECK(off >= LA9310_VSPA_SHM_BASE_OFF &&
          eld_range(LA9310_VSPA_SHM_BASE_OFF + LA9310_VSPA_SHM_TOTAL_BYTES, off, len));
    memcpy(dst, e->tcmu + VSPA_VCPU_BAR2_OFFSET + off, len);
    return 0;
}

/* Only the hardware side is simulated. Dispatch, mailbox encoding, DMEM
 * addressing and async completion on the M4 all go through the real bridge. */
static int sim_mbox_send(void *ctx, uint32_t msb, uint32_t lsb) {
    sim_env_t *e = ctx;
    la9310_m4_vspa_cmd_t cmd;
    la9310_vspa_phy_meta_t meta;
    la9310_vspa_om_stats_t stats;
    uint16_t seq, off, len;
    uint8_t op, data[LA9310_PHY_MAX_DATA_BYTES];
    CHECK(e->phy_running && e->loopback && !e->reply_ready);
    CHECK(la9310_vspa_mbox1_unpack_cmd(msb, lsb, &op, &seq, &off, &len));
    sim_dmem_read(e, LA9310_VSPA_SHM_CMD_OFF, &cmd, sizeof(cmd));
    CHECK(op == LA9310_M4_VSPA_OP_PHY_LOOPBACK && cmd.opcode == op && cmd.seq == seq);
    CHECK(cmd.mbox_id == LA9310_VSPA_MBOX_PHY_ID && cmd.dmem_offset == off && cmd.dmem_len == len);
    CHECK(off == LA9310_VSPA_SHM_TX_OFF && la9310_phy_qpsk_len_valid(len));
    sim_dmem_read(e, off, data, len);
    sim_dmem_write(e, LA9310_VSPA_SHM_RX_OFF, data, len);
    sim_dmem_read(e, LA9310_VSPA_SHM_META_OFF, &meta, sizeof(meta));
    sim_dmem_read(e, LA9310_VSPA_SHM_STATS_OFF, &stats, sizeof(stats));
    stats.tx_bursts++;
    stats.rx_bursts++;
    meta.axiq_loopbacks++;
    sim_dmem_write(e, LA9310_VSPA_SHM_META_OFF, &meta, sizeof(meta));
    sim_dmem_write(e, LA9310_VSPA_SHM_STATS_OFF, &stats, sizeof(stats));
    la9310_vspa_mbox1_pack_resp(LA9310_M4_VSPA_STATUS_OK, seq, len, 0, &e->reply_msb, &e->reply_lsb);
    e->reply_ready = true;
    return 0;
}

static int sim_mbox_recv(void *ctx, uint32_t *msb, uint32_t *lsb) {
    sim_env_t *e = ctx;
    if (!e->reply_ready)
        return 0;
    *msb = e->reply_msb;
    *lsb = e->reply_lsb;
    e->reply_ready = false;
    return 1;
}

static int sim_tx_cb(void *ctx, const uint8_t *data, size_t len) {
    m4_vspa_phy_bridge_t *bridge = ctx;
    sim_env_t *e = bridge->ops.hw_ctx;
    /* Fault injection at wire egress for the late-first-OM recovery test. */
    if (atomic_load(&e->drop_om_count)) {
        la9310_link_hdr_t hdr;
        CHECK(len >= LA9310_LINK_HDR_BYTES);
        la9310_link_hdr_unpack(data, &hdr);
        CHECK(hdr.msg_type == LA9310_LINK_MSG_OM_RESP);
        atomic_fetch_sub(&e->drop_om_count, 1);
        return (int)len;
    }
    return m4_vlink_write_tx(&e->vlink_ad, data, len);
}

static void sim_m4_boot_once(sim_env_t *e) {
    struct la9310_ccsr_dcr *dcr = (struct la9310_ccsr_dcr *)(e->ccsr + DCR_OFFSET);
    volatile la9310_vlink_region_t *reg =
        (volatile la9310_vlink_region_t *)(e->tcmu + LA9310_VLINK_TCMU_OFFSET);

    /* Exact strict_boot_clock_handshake() sequence from strict_vlink_main.c */
    reg->ring.ctrl.m4_state = (uint32_t)LA9310_VLINK_STATE_BOOTING;
    __sync_synchronize();
    *(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] =
        LA9310_HOST_START_CLOCK_CONFIG;
    __sync_synchronize();

    while (!atomic_load(&e->stop) &&
           *(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] !=
               LA9310_HOST_COMPLETE_CLOCK_CONFIG) {
        usleep(500);
    }
    if (atomic_load(&e->stop))
        return;

    CHECK(m4_rtx_ctrl_init(&e->rtx, &e->rtx_ops) == M4_PROTO_OK);
    CHECK(m4_om_agent_init(&e->om, &(m4_om_agent_hooks_t){sim_om_uptime, sim_om_temp, e}) ==
          M4_PROTO_OK);
    const m4_vspa_bridge_ops_t ops = {
        .mbox1_send = sim_mbox_send, .mbox1_try_recv = sim_mbox_recv,
        .dmem_write = sim_dmem_write, .dmem_read = sim_dmem_read,
        .get_now_ms = sim_om_uptime, .hw_ctx = e
    };
    m4_proto_cfg_t pcfg = {.user_ctx = &e->bridge};
    CHECK(m4_vspa_bridge_init(&e->bridge, &e->proto, &e->om, &e->rtx, &ops) == M4_PROTO_OK);
    CHECK(m4_proto_init_ex(&e->proto, &pcfg, sim_tx_cb, m4_vspa_bridge_async_submit_cb) == M4_PROTO_OK);
    m4_vlink_hooks_t hooks = {.hw_ctx = e, .pre_activate_cb = sim_phy_activate};
    uint32_t flags = m4_rtx_ctrl_compose_vlink_flags(&e->rtx, LA9310_VLINK_M4_BASE_STRICT_FLAGS);
    CHECK(m4_vlink_init(&e->vlink_ad, reg, flags, &hooks) == M4_PROTO_OK);
    CHECK(reg->ring.ctrl.m4_state == LA9310_VLINK_STATE_STRICT_READY && sim_rtx_verify_vspa(e));
    *(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] =
        LA9310_HOST_START_DRIVER_INIT;
    __sync_synchronize();
    atomic_fetch_add(&e->restart_count, 1);
}

static void *sim_m4_thread(void *arg) {
    sim_env_t *e = (sim_env_t *)arg;
    uint8_t rx_buf[LA9310_VLINK_RING_SIZE];

    if (e->rom_boot) {
        while (!atomic_load(&e->stop) && ioread32(e->tcmu) != PREAMBLE)
            usleep(100);
    }
    sim_m4_boot_once(e);
    while (!atomic_load(&e->stop)) {
        if (atomic_exchange(&e->req_restart, 0) != 0) {
            sim_m4_boot_once(e);
            continue;
        }
        if (atomic_load(&e->wedge_active) != 0) {
            usleep(1000);
            continue;
        }

        m4_om_agent_refresh(&e->om, &e->proto);
        uint32_t new_epoch = 0;
        int ep_rc = m4_vlink_poll_epoch(&e->vlink_ad, &new_epoch);
        if (ep_rc == (int)M4_VLINK_EVT_RESET_PENDING) {
            int q_rc;
            m4_vspa_bridge_on_session_reset(&e->bridge);
            m4_proto_reset(&e->proto);
            q_rc = m4_rtx_ctrl_quiesce(&e->rtx);
            e->vlink_ad.m4_flags = m4_rtx_ctrl_compose_vlink_flags(&e->rtx, e->vlink_ad.m4_flags);
            (void)m4_vlink_enter_quiesced(&e->vlink_ad, q_rc == M4_PROTO_OK ? 1 : 0);
            usleep(1000);
            continue;
        } else if (ep_rc == (int)M4_VLINK_EVT_PARK_REQ) {
            m4_vspa_bridge_on_session_reset(&e->bridge);
            m4_proto_reset(&e->proto);
            e->vlink_ad.m4_flags = m4_rtx_ctrl_compose_vlink_flags(&e->rtx, e->vlink_ad.m4_flags);
            (void)m4_vlink_enter_parked(&e->vlink_ad);
            continue;
        } else if (ep_rc == (int)M4_VLINK_EVT_RESUME_REQ) {
            m4_vspa_bridge_on_session_reset(&e->bridge);
            m4_proto_reset(&e->proto);
            CHECK(m4_rtx_ctrl_init(&e->rtx, &e->rtx_ops) == M4_PROTO_OK);
            e->vlink_ad.m4_flags = sim_phy_activate(e, e->vlink_ad.region->ring.ctrl.host_flags,
                                                   e->vlink_ad.m4_flags);
            (void)m4_vlink_enter_parked(&e->vlink_ad);
            continue;
        } else if (ep_rc == (int)M4_VLINK_EVT_EPOCH) {
            m4_vspa_bridge_on_session_reset(&e->bridge);
            (void)m4_proto_set_session_epoch(&e->proto, new_epoch);
        }

        if (m4_vlink_is_active(&e->vlink_ad))
            (void)m4_vspa_bridge_service_vlink(&e->bridge, &e->vlink_ad, rx_buf, sizeof(rx_buf));
        usleep(500);
    }
    return NULL;
}

struct pci_dev *pci_get_domain_bus_and_slot(int d, unsigned b, unsigned df) {
    return sim->enumerated && !d && b == sim->bus.number && !df ? &sim->pdev : NULL;
}

void pci_stop_and_remove_bus_device(struct pci_dev *p) {
    CHECK(p == &sim->pdev && sim->enumerated);
    if (vlink.pdev)
        la9310_vlink_remove(&sim->dev);
    sim->enumerated = false;
}

unsigned long pci_resource_len(struct pci_dev *p, int bar) {
    CHECK(p == &sim->pdev);
    return sim->dev.mem_regions[bar].size;
}

void *pci_iomap(struct pci_dev *p, int bar, unsigned long max) {
    CHECK(p == &sim->pdev && max <= sim->dev.mem_regions[bar].size);
    return sim->dev.mem_regions[bar].vaddr;
}

static int sim_suspend(struct device *d) {
    CHECK(d == &sim->rc && !sim->enumerated);
    atomic_store(&sim->stop, 1);
    pthread_join(sim->thr, NULL);
    sim->resets++;
    return 0;
}

static int sim_resume(struct device *d) {
    CHECK(d == &sim->rc);
    memset(sim->tcmu, 0, sizeof(sim->tcmu));
    memset(sim->ccsr, 0, sizeof(sim->ccsr));
    atomic_store(&sim->stop, 0);
    sim->rom_boot = true;
    sim->phy_version = 0;
    sim->phy_running = false;
    sim->loopback = false;
    return pthread_create(&sim->thr, NULL, sim_m4_thread, sim);
}

unsigned pci_rescan_bus(struct pci_bus *bus) {
    CHECK(bus == &sim->bus);
    if (!sim->enumerated) {
        bool prev_mode = vlink.vspa_loaded;
        sim->enumerated = true;
        (void)la9310_vlink_probe(&sim->dev);
        CHECK(!atomic_read(&vlink.pub_online) && prev_mode == vlink.vspa_loaded);
    }
    return 1;
}

static void exchange_om_over_fh(struct file *f, uint16_t seq) {
    la9310_link_hdr_t req = {
        .magic = LA9310_LINK_MAGIC,
        .proto_major = LA9310_PROTO_VERSION_MAJOR,
        .proto_minor = LA9310_PROTO_VERSION_MINOR,
        .msg_type = LA9310_LINK_MSG_OM_REQ,
        .seq = seq,
        .payload_crc16 = LA9310_LINK_CRC16_INIT,
    };
    uint8_t tx[LA9310_LINK_HDR_BYTES];
    uint8_t rx[LA9310_LINK_HDR_BYTES + LA9310_OM_TELEMETRY_BYTES];
    loff_t pos = 0;

    la9310_link_hdr_pack_with_crc(&req, tx);
    CHECK(vlink_write(f, (const char *)tx, sizeof(tx), &pos) == (ssize_t)sizeof(tx));

    size_t got = 0;
    while (got < sizeof(rx)) {
        ssize_t n = vlink_read(f, (char *)(rx + got), sizeof(rx) - got, &pos);
        CHECK(n > 0);
        got += (size_t)n;
    }
    la9310_link_hdr_t resp;
    la9310_om_telemetry_t tel;
    la9310_link_hdr_unpack(rx, &resp);
    la9310_om_telemetry_unpack(rx + LA9310_LINK_HDR_BYTES, &tel);
    CHECK(resp.magic == LA9310_LINK_MAGIC);
    CHECK(resp.msg_type == LA9310_LINK_MSG_OM_RESP);
    CHECK(resp.seq == seq);
    CHECK((tel.no_pcie_flags & 0x0Fu) == 0x0Fu);
}

static struct la9310_vlink_status maint_status(void) {
    struct la9310_vlink_status st;
    memset(&st, 0, sizeof(st));
    st.struct_size = sizeof(st);
    CHECK(get_status(&st, NULL) == 0);
    return st;
}

static struct la9310_maint_reload_ex_req reload_request(const char *vspa_name) {
    struct la9310_maint_reload_ex_req req = {.struct_size = sizeof(req)};
    strscpy(req.vspa_fw_name, vspa_name, sizeof(req.vspa_fw_name));
    return req;
}

static long reload_ex(struct la9310_maint_reload_ex_req *req) {
    return maint_ioctl(NULL, LA9310_MAINT_IOCTL_RELOAD_EX, (unsigned long)req);
}

static unsigned rejected_cases;

static void check_rejected(struct file *live, struct la9310_maint_reload_ex_req *req, long expected) {
    unsigned resets = sim->resets;
    u32 epoch = maint_status().epoch;
    CHECK(reload_ex(req) == expected);
    CHECK(req->total_ms < 500 && sim->resets == resets);
    CHECK(maint_status().epoch == epoch && maint_status().online);
    CHECK(atomic_read(&vlink.monitor_enabled));
    exchange_om_over_fh(live, ++rejected_cases);
}

static void test_resident_memory_regions(struct file *live, struct la9310_maint_reload_ex_req *req) {
    bad = good;
    bad.eh.e_phnum--; /* Remove both stack headers, leaving no unmatched segment. */
    bad.sh[6] = (Elf32_Shdr){0};
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[3].p_memsz--;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[6].sh_addr = bad.ph[3].p_vaddr = 0x37f0;
    bad.ph[3].p_paddr -= 0x10;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[3] = (Elf32_Shdr){0}; /* Remove both .vdram headers. */
    bad.ph[1] = bad.ph[--bad.eh.e_phnum];
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[1].p_memsz--; /* Last byte of the shared slot lies outside the segment. */
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[3].sh_addr = bad.ph[1].p_vaddr = 0x90;
    bad.ph[1].p_paddr += 0x10;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[4] = (Elf32_Shdr){0}; /* Remove both .idram headers. */
    bad.ph[2] = bad.ph[--bad.eh.e_phnum];
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[2].p_memsz = 17;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[4].sh_addr = bad.ph[2].p_vaddr = 0x4100;
    bad.ph[2].p_paddr += 0x100;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[3].sh_addr = bad.ph[1].p_vaddr = 0x40;
    bad.ph[1].p_paddr -= 0x40;
    bad.ph[1].p_memsz += 0x40; /* Still contains every byte of the shared slot. */
    check_rejected(live, req, -EINVAL);
}

static void test_resident_preflight(struct file *live, struct la9310_maint_reload_ex_req *req) {
    bad = good;
    bad.ph[4] = bad.ph[0];
    bad.ph[4].p_offset++;
    bad.eh.e_phnum++;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[3].p_type = PT_NOTE;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[1].p_filesz++;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[1].p_memsz = 0x3781; /* One byte of BSS in the stack reservation. */
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.eh.e_entry = 16;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.eh.e_type = ET_REL;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[2].sh_addr = bad.ph[0].p_vaddr = bad.ph[0].p_paddr = 16;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[0].p_paddr = 0xa0000000;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[1].p_paddr = 0x02000080;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[3].p_memsz++;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[6].sh_size = 16;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[0].p_memsz++;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[2].sh_flags |= SHF_WRITE;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.ph[1].p_flags |= PF_X;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[6].sh_name = bad.sh[5].sh_name;
    check_rejected(live, req, -EINVAL);
    bad = good;
    bad.sh[6].sh_name = bad.sh[3].sh_name;
    check_rejected(live, req, -EINVAL);
}

struct expected_section {
    enum vspa_resident bank;
    u32 lma, size, extent;
};

/* Run the production DMA loop before the M4 thread starts. Check destinations
 * by bank and address independently of the DMA registers written by the driver.
 */
static void check_dma_contents(struct vspa_image *image, const struct expected_section *layout,
                               unsigned n) {
    u8 *dmem = sim->tcmu + VSPA_VCPU_BAR2_OFFSET;
    u32 *regs = (u32 *)(sim->ccsr + VSPA_CCSR_OFFSET);
    CHECK(image->count == n && !sim->scratch);
    sim->scratch = malloc(SZ_256K);
    CHECK(sim->scratch);
    memset(sim->scratch, 0xa5, SZ_256K);
    memset(sim->pram, 0xa5, sizeof(sim->pram));
    memset(sim->ipram, 0xa5, sizeof(sim->ipram));
    memset(dmem, 0xa5, 0x8000);
    sim->pdev.cmd_reg = PCI_COMMAND_MASTER;
    iowrite32(PCIE_ATU_ENABLE, sim->ccsr + PCIE_RHOM_DBI_BASE + PCIE_ATU_CR2);
    iowrite32(LA9310_VLINK_STATE_STRICT_READY,
              &ctrl(sim->tcmu + LA9310_VLINK_TCMU_OFFSET)->m4_state);
    CHECK(transfer_vspa_image(regs, image, sim->scratch) == 0 && sim->transfers == n);
    for (unsigned i = 0; i < n; i++) {
        const struct expected_section *e = &layout[i];
        const struct vspa_section *section = NULL;
        for (unsigned j = 0; j < n; j++)
            if (image->sections[j].bank == &vspa_banks[e->bank])
                section = &image->sections[j];
        CHECK(section && section->lma == e->lma && section->size == e->size);
        CHECK(section->extent == e->extent);
        const u8 *dest = e->bank == VPRAM_BANK ? sim->pram : e->bank == IPRAM_BANK ? sim->ipram : dmem;
        if (e->size)
            CHECK(!memcmp(dest + e->lma, image->fw->data + section->offset, e->size));
        for (u32 j = e->size; j < e->extent; j++)
            CHECK(dest[e->lma + j] == 0);
    }
    for (u32 j = 0; j < LA9310_VSPA_SHM_BASE_OFF; j++)
        CHECK(dmem[j] == 0xa5);
    free(sim->scratch);
    sim->scratch = NULL;
    sim->transfers = 0;
}

static void test_resident_layout(void) {
    struct expected_section layout[] = {
        {VPRAM_BANK, 0, 17, 32}, {VDRAM_BANK, 0x80, 17, 0x3780},
        {IDRAM_BANK, 0x4000, 0, 0x1000}, {IPRAM_BANK, 0, 17, 32},
        {STACK_BANK, 0x3800, 0, 0x800}
    };
    struct vspa_image image = {.fw = &bad_fw};
    make_eld(&bad, LA9310_PROTO_VERSION_MAJOR);
    bad.sh[4].sh_type = SHT_NOBITS;
    bad.ph[2].p_filesz = 0;
    bad.sh[4].sh_size = bad.ph[2].p_memsz;
    bad.ph[1].p_memsz = 0x3780; /* Ends exactly where the VCPU stack starts. */
    bad.sh[6].sh_size = bad.ph[3].p_memsz;
    bad.sh[5] = bad.sh[2];
    bad.sh[5].sh_name = bad.sh[6].sh_name + sizeof("memory_stack_and_heap");
    bad.ph[4] = bad.ph[0];
    bad.ph[4].p_paddr = 3u << 24;
    bad.eh.e_phnum++;
    CHECK(validate_vspa_eld(&bad_fw, &image) == 0);
    check_dma_contents(&image, layout, ARRAY_SIZE(layout));
    bad.sh[3].sh_type = SHT_NOBITS;
    bad.ph[1].p_filesz = layout[1].size = 0;
    image.count = 0;
    CHECK(validate_vspa_eld(&bad_fw, &image) == 0);
    check_dma_contents(&image, layout, ARRAY_SIZE(layout));
    puts("[ELF LAYOUT PASS] Five resident banks, file bytes and zero fill through full DMEM extents");
}

static void test_mode_flags(void) {
    for (unsigned row = 0; row < 32; row++) {
        bool loaded = row & 16u, degraded = row & 8u;
        bool active = row & 4u, quiet = row & 2u, mismatch = row & 1u;
        u32 flags = LA9310_VLINK_M4_BASE_STRICT_FLAGS |
            (active ? LA9310_VLINK_M4_FLAG_VSPA_ACTIVE : 0) |
            (quiet ? LA9310_VLINK_M4_FLAG_VSPA_QUIESCENT : 0) |
            (mismatch ? LA9310_VLINK_M4_FLAG_VSPA_VER_MISMATCH : 0);
        bool valid = (!loaded && quiet && !active && !mismatch) ||
                     (loaded && active && !quiet && !mismatch) ||
                     (loaded && degraded && quiet && !active && mismatch);
        CHECK(valid_mode_flags(flags, loaded, degraded) == valid);
    }
    puts("[MODE PASS] 32/32 mode truth-table rows");
}

static void check_sysfs_attr(const char *name, const char *expected) {
    char buf[4096];
    for (unsigned i = 0; maint_attrs[i]; i++) {
        struct device_attribute *attr = (struct device_attribute *)maint_attrs[i];
        if (strcmp(attr->attr.name, name))
            continue;
        CHECK(attr->attr.mode == 0444);
        CHECK(attr->show(&sim->pdev.dev, attr, buf) == (ssize_t)strlen(expected));
        CHECK(!strcmp(buf, expected));
        return;
    }
    CHECK(!"Missing maintenance attribute");
}

static void check_sysfs_config(const char *m4, const char *vspa, const char *degraded) {
    check_sysfs_attr("current_m4_fw", m4);
    check_sysfs_attr("current_vspa_fw", vspa);
    check_sysfs_attr("allow_vspa_degraded", degraded);
}

static void read_exact(struct file *f, uint8_t *dest, size_t len) {
    loff_t pos = 0;
    while (len) {
        ssize_t n = vlink_read(f, (char *)dest, len, &pos);
        CHECK(n > 0 && (size_t)n <= len);
        dest += n;
        len -= (size_t)n;
    }
}

static void exchange_passthrough(struct file *f, uint16_t seq, const u8 *payload, uint16_t len,
                                 u8 *reply, uint16_t reply_len) {
    uint8_t frame[LA9310_LINK_HDR_BYTES + LA9310_LINK_MAX_PAYLOAD];
    la9310_link_hdr_t hdr = {
        .magic = LA9310_LINK_MAGIC, .proto_major = LA9310_PROTO_VERSION_MAJOR,
        .proto_minor = LA9310_PROTO_VERSION_MINOR, .msg_type = LA9310_LINK_MSG_PASSTHROUGH_TX,
        .seq = seq, .payload_len = len, .payload_crc16 = la9310_link_crc16(payload, len)
    };
    loff_t pos = 0;
    la9310_link_hdr_pack_with_crc(&hdr, frame);
    memcpy(frame + LA9310_LINK_HDR_BYTES, payload, len);
    size_t size = LA9310_LINK_HDR_BYTES + len;
    CHECK(vlink_write(f, (char *)frame, size, &pos) == (ssize_t)size);
    read_exact(f, frame, LA9310_LINK_HDR_BYTES);
    la9310_link_hdr_unpack(frame, &hdr);
    CHECK(hdr.magic == LA9310_LINK_MAGIC && hdr.hdr_crc16 == la9310_link_hdr_compute_crc(frame));
    CHECK(hdr.msg_type == LA9310_LINK_MSG_PASSTHROUGH_RX && hdr.seq == seq && hdr.payload_len == reply_len);
    read_exact(f, reply, reply_len);
    CHECK(hdr.payload_crc16 == la9310_link_crc16(reply, reply_len));
}

static void exchange_phy(struct file *f, uint16_t seq) {
    uint8_t payload[LA9310_PHY_REQ_HDR_BYTES + LA9310_PHY_QPSK_BLOCK_BYTES];
    uint8_t reply[LA9310_PHY_RESP_HDR_BYTES + LA9310_PHY_QPSK_BLOCK_BYTES];
    la9310_phy_req_hdr_t req = {.subcmd = LA9310_PHY_SUBCMD_LOOPBACK, .data_len = LA9310_PHY_QPSK_BLOCK_BYTES};
    la9310_phy_resp_hdr_t resp;
    la9310_phy_req_hdr_pack(&req, payload);
    for (unsigned i = 0; i < req.data_len; i++)
        payload[LA9310_PHY_REQ_HDR_BYTES + i] = (u8)(seq + i);
    exchange_passthrough(f, seq, payload, sizeof(payload), reply, sizeof(reply));
    CHECK(!memcmp(reply, "PHR:", 4) && la9310_phy_resp_hdr_unpack(reply, &resp));
    CHECK(resp.subcmd == req.subcmd && resp.vspa_status == LA9310_M4_VSPA_STATUS_OK);
    CHECK(resp.tx_bursts && resp.rx_bursts && resp.axiq_loopbacks);
    CHECK(resp.vspa_proto_ver == sim->phy_version && resp.recovered_len == req.data_len);
    CHECK(!memcmp(payload + LA9310_PHY_REQ_HDR_BYTES, reply + LA9310_PHY_RESP_HDR_BYTES, req.data_len));
}

static void test_active_restart(struct inode *ino, struct file *live) {
    const uint8_t m4[] = "M4X:x";
    uint8_t reply[sizeof(m4) - 1];
    loff_t pos = 0;
    unsigned resets = sim->resets, transfers = sim->transfers, avi = sim->armed_avi_resets;
    u32 epoch = maint_status().epoch;
    exchange_phy(live, 501);
    exchange_passthrough(live, 502, m4, sizeof(reply), reply, sizeof(reply));
    CHECK(!memcmp(reply, "M4R:", 4) && reply[4] == ('x' ^ M4_OM_TRANSFORM_XOR_KEY));

    atomic_store(&sim->req_restart, 1);
    ktime_t deadline = phase_deadline(2000);
    while (ioread32(boot_handshake(sim->ccsr)) != LA9310_HOST_START_CLOCK_CONFIG) {
        CHECK(ktime_get_boottime() < deadline);
        usleep(100);
    }
    CHECK(sim->regs.vcpu_ctrl & BIT(25));
    CHECK(sim->regs.axislv_goen0 && sim->regs.axislv_goen1);
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    struct la9310_vlink_status st = maint_status();
    CHECK(sim->armed_avi_resets == avi + 1 && sim->resets == resets && sim->transfers == transfers);
    CHECK(st.online && st.epoch > epoch && st.m4_state == LA9310_VLINK_STATE_ACTIVE);
    CHECK(st.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_ACTIVE);
    CHECK(vlink_read(live, (char *)reply, 1, &pos) == -EIO);
    CHECK(vlink_write(live, (char *)m4, 1, &pos) == -EIO);
    CHECK(vlink_release(ino, live) == 0);
    *live = (struct file){0};
    CHECK(vlink_open(ino, live) == 0);
    exchange_phy(live, 503);
    puts("[ACTIVE RESTART PASS] Retained wake and DMA cleared before STRICT_READY, fresh epoch serves PHY");
}

static void start_publication(enum publication scenario, unsigned flips) {
    CHECK(!marker_refs);
    last_image_path[0] = '\0';
    publication = scenario;
    marker_present = scenario != MIGRATE && scenario != UNMANAGED;
    missing_member = false;
    generation = marker_reads = 0;
    flips_left = flips;
    memset(immutable_reads, 0, sizeof(immutable_reads));
    memset(canonical_reads, 0, sizeof(canonical_reads));
}

static void test_release_generation(void) {
    struct inode ino = {};
    struct file live = {};
    struct la9310_maint_reload_ex_req req = reload_request(PHY_NAME);
    strcpy(req.m4_fw_name, STRICT_FIRMWARE);
    new_eld = good;
    new_eld.data[0][1] = 0x77;
    start_publication(PUBLISH_ROLLBACK, 1);
    unsigned resets = sim->resets;
    CHECK(reload_ex(&req) == 0 && req.vspa_loaded && sim->resets == ++resets);
    CHECK(sim->loaded_m4_tag == m4_bytes[0] && sim->loaded_phy_tag == good.data[0][1]);
    CHECK(!generation && !flips_left && marker_reads == 2);
    CHECK(immutable_reads[0][0] == 1 && immutable_reads[0][1] == 1);
    CHECK(!canonical_reads[0] && !canonical_reads[1]);

    start_publication(MIGRATE, 0);
    CHECK(reload_ex(&req) == 0 && req.vspa_loaded && sim->resets == ++resets);
    CHECK(sim->loaded_m4_tag == new_m4_bytes[0] && sim->loaded_phy_tag == new_eld.data[0][1]);
    CHECK(marker_reads == 4 && canonical_reads[0] == 1 && canonical_reads[1] == 1);
    CHECK(immutable_reads[1][0] == 1 && immutable_reads[1][1] == 1);

    start_publication(PRUNE, 1);
    CHECK(reload_ex(&req) == 0 && req.vspa_loaded && sim->resets == ++resets);
    CHECK(sim->loaded_m4_tag == new_m4_bytes[0] && sim->loaded_phy_tag == new_eld.data[0][1]);
    CHECK(marker_reads == 4 && immutable_reads[0][0] == 1 && immutable_reads[0][1] == 1);
    CHECK(immutable_reads[1][0] == 1 && immutable_reads[1][1] == 1);
    CHECK(!canonical_reads[0] && !canonical_reads[1]);

    CHECK(vlink_open(&ino, &live) == 0);
    start_publication(PRUNE, 3);
    check_rejected(&live, &req, -EAGAIN);
    CHECK(!flips_left && marker_reads == 6 && !marker_refs);
    CHECK(!canonical_reads[0] && !canonical_reads[1]);
    exchange_phy(&live, 504);
    start_publication(STABLE, 0);
    missing_member = true;
    check_rejected(&live, &req, -ENOENT);
    strcpy(req.vspa_fw_name, "la9310_vspa_phy_badver.eld");
    check_rejected(&live, &req, -ENOENT);
    CHECK(!canonical_reads[0] && !canonical_reads[1]);
    CHECK(vlink_release(&ino, &live) == 0);

    start_publication(STABLE, 0);
    req = reload_request("phy.eld");
    strcpy(req.m4_fw_name, "other.bin");
    CHECK(reload_ex(&req) == 0 && req.vspa_loaded);
    CHECK(canonical_reads[0] == 1 && canonical_reads[1] == 1);
    CHECK(immutable_reads[0][0] == 1 && immutable_reads[0][1] == 1 && !marker_refs);
    start_publication(UNMANAGED, 0);
    puts("[GENERATION PASS] Immutable pair across rollback, legacy migration, prune retry and retry cap");
}

static void test_release_withdrawal(struct file *live, const char *phy_name) {
    struct la9310_maint_reload_ex_req req = reload_request(phy_name);
    strcpy(req.m4_fw_name, STRICT_FIRMWARE);

    start_publication(WITHDRAW_AFTER_OPEN, 0);
    check_rejected(live, &req, -EAGAIN);
    CHECK(marker_reads == 4 && !marker_present && !marker_refs);
    CHECK(immutable_reads[0][0] == 1 && immutable_reads[0][1] == !!phy_name[0]);
    CHECK(!canonical_reads[0] && !canonical_reads[1]);

    /* Only the initial, legacy attempt may read the canonical images. */
    start_publication(WITHDRAW_AFTER_CLOSE, 0);
    check_rejected(live, &req, -EAGAIN);
    CHECK(marker_reads == 4 && !marker_present && !marker_refs);
    CHECK(canonical_reads[0] == 1 && canonical_reads[1] == !!phy_name[0]);
}

static void test_m4_only_release(void) {
    struct inode ino = {};
    struct file live = {};
    struct la9310_maint_reload_ex_req req = reload_request("");
    unsigned resets = sim->resets;
    strcpy(req.m4_fw_name, STRICT_FIRMWARE);

    start_publication(STABLE, 0);
    CHECK(reload_ex(&req) == 0 && !req.vspa_loaded && sim->resets == ++resets);
    CHECK(!strcmp(last_image_path, "la9310-releases/r-100-1/la9310_strict_vlink.bin"));
    CHECK(marker_reads == 2 && !canonical_reads[0] && immutable_reads[0][0] == 1);

    CHECK(vlink_open(&ino, &live) == 0);
    start_publication(MALFORMED, 0);
    check_rejected(&live, &req, -EINVAL);
    CHECK(marker_reads == 1 && !last_image_path[0] && !marker_refs);
    start_publication(PRUNE, 3);
    check_rejected(&live, &req, -EAGAIN);
    CHECK(marker_reads == 6 && !flips_left && !canonical_reads[0]);
    CHECK(immutable_reads[0][0] == 2 && immutable_reads[1][0] == 1);
    test_release_withdrawal(&live, "");
    test_release_withdrawal(&live, PHY_NAME);
    CHECK(vlink_release(&ino, &live) == 0);

    start_publication(MIGRATE, 0);
    CHECK(reload_ex(&req) == 0 && !req.vspa_loaded && sim->resets == ++resets);
    CHECK(marker_reads == 4 && canonical_reads[0] == 1 && immutable_reads[1][0] == 1);
    CHECK(!strcmp(last_image_path, "la9310-releases/legacy-200-2/la9310_strict_vlink.bin"));
    CHECK(sim->loaded_m4_tag == new_m4_bytes[0]);

    start_publication(MALFORMED, 0);
    strcpy(req.m4_fw_name, "other.bin");
    CHECK(reload_ex(&req) == 0 && !req.vspa_loaded && sim->resets == ++resets);
    CHECK(!marker_reads && !strcmp(last_image_path, "other.bin"));
    start_publication(UNMANAGED, 0);
    puts("[M4-ONLY PASS] Immutable lookup, marker rejection, migration retry and custom lookup");
}

static void test_release_ids(void) {
    const char *invalid[] = {"", "\n", "r-1-", "r--2", "legacy-1", "r-1-1/", "r-..-1",
                             "r-1-2\n\n", "r-1-2x", "R-1-2", "r-1-2-3", "r-1-2\r\n"};
    char id[RELEASE_ID_MAX + 1];
    for (unsigned i = 0; i < ARRAY_SIZE(invalid); i++) {
        struct firmware fw = {strlen(invalid[i]), (const u8 *)invalid[i]};
        CHECK(parse_release_id(&fw, id) == -EINVAL);
    }
    u8 bytes[RELEASE_ID_MAX + 2] = "r-1-";
    memset(bytes + 4, '2', sizeof(bytes) - 4);
    struct firmware fw = {RELEASE_ID_MAX + 1, bytes};
    CHECK(parse_release_id(&fw, id) == -EINVAL);
    bytes[RELEASE_ID_MAX] = '\n';
    CHECK(parse_release_id(&fw, id) == 0 && strlen(id) == RELEASE_ID_MAX);
    bytes[5] = 0;
    CHECK(parse_release_id(&fw, id) == -EINVAL);
}

static void test_overlay_and_missing_images(struct file *live) {
    struct la9310_maint_reload_ex_req req = reload_request("bad.eld");
    const size_t names = good.sh[5].sh_name + sizeof(".mw_info");
    for (size_t off = names; good.names[off]; off += strlen(good.names + off) + 1) {
        bad = good;
        bad.sh[5].sh_name = off; /* Non-allocated sections are checked too. */
        check_rejected(live, &req, -EINVAL);
    }
    const u32 rejected_types[] = {0x70000000u, 0x70000001u, 0x70000002u, 0x70000005u};
    for (unsigned i = 0; i < ARRAY_SIZE(rejected_types); i++) {
        bad = good;
        bad.sh[5] = (Elf32_Shdr){.sh_type = rejected_types[i], .sh_flags = SHF_EXECINSTR};
        check_rejected(live, &req, -EINVAL);
    }
    bad = good;
    bad.sh[5].sh_flags = SHF_ALLOC;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.sh[2].sh_type = 0x70000000u;
    check_rejected(live, &req, -EINVAL);
    req = reload_request("missing.eld");
    check_rejected(live, &req, -ENOENT);
    req = reload_request("phy.eld");
    strcpy(req.m4_fw_name, "missing.bin");
    check_rejected(live, &req, -ENOENT);
    puts("[VSPA PASS 2/6] Overlay names/types and missing firmware rejected before reset");
}

static void test_invalid_vspa_reloads(struct file *live) {
    struct la9310_maint_reload_ex_req req = reload_request("bad.eld");
    test_resident_memory_regions(live, &req);
    test_resident_preflight(live, &req);
    size_t big_size = sizeof(bad) + 32769;
    u8 *big = calloc(1, big_size);
    CHECK(big);
    bad = good;
    bad.sh[2].sh_offset = bad.ph[0].p_offset = sizeof(bad);
    bad.sh[2].sh_size = bad.ph[0].p_filesz = bad.ph[0].p_memsz = 32769;
    memcpy(big, &bad, sizeof(bad));
    bad_fw = (struct firmware){big_size, big};
    check_rejected(live, &req, -EINVAL);
    free(big);
    bad_fw = (struct firmware){sizeof(bad), (u8 *)&bad};
    bad = good;
    bad.sh[3].sh_addr = bad.ph[1].p_vaddr = 1;
    bad.ph[1].p_paddr++;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.ph[0].p_paddr++;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.eh.e_shoff = UINT32_MAX;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.eh.e_phoff = UINT32_MAX;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.sh[1].sh_size = UINT32_MAX;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.sh[4].sh_name = UINT32_MAX;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.names[bad.sh[1].sh_size - 1] = 'x';
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.sh[2].sh_type = SHT_NOBITS;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.ph[2].p_paddr = 0x3ff0;
    check_rejected(live, &req, -EINVAL);
    bad = good;
    bad.sh[2].sh_name = bad.sh[1].sh_name;
    check_rejected(live, &req, -EINVAL);
    req = reload_request("../phy.eld");
    check_rejected(live, &req, -EINVAL);
    memset(req.vspa_fw_name, 'X', sizeof(req.vspa_fw_name));
    check_rejected(live, &req, -EINVAL);
    req = reload_request("phy.eld");
    req.flags = 8;
    check_rejected(live, &req, -EINVAL);
    req.flags = 0;
    req.struct_size--;
    check_rejected(live, &req, -EINVAL);
}

static void test_vspa_version_mismatch(void) {
    make_eld(&bad, LA9310_PROTO_VERSION_MAJOR + 1);
    struct la9310_maint_reload_ex_req req = reload_request("bad.eld");
    strcpy(req.m4_fw_name, "other.bin");
    CHECK(reload_ex(&req) == -EPROTO);
    CHECK(req.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_VER_MISMATCH);
    CHECK(req.vspa_loaded && req.vspa_proto_ver == ((LA9310_PROTO_VERSION_MAJOR + 1) << 16));
    CHECK(req.sentinels_ok && !req.outbound_active_mask && !req.bus_master_enabled && !req.msi_enabled);
    CHECK(!maint_status().online && !vlink.scratch_bytes && !sim->scratch);
    CHECK(!outbound_mask(sim->ccsr + PCIE_RHOM_DBI_BASE) && !(sim->pdev.cmd_reg & PCI_COMMAND_MASTER));
    CHECK(!strcmp(vlink.current_fw, STRICT_FIRMWARE) && !strcmp(vlink.current_vspa_fw, "phy.eld"));
    check_sysfs_config(STRICT_FIRMWARE "\n", "phy.eld\n", "0\n");
    req.flags = LA9310_MAINT_FLAG_ALLOW_VSPA_DEGRADED;
    CHECK(reload_ex(&req) == 0 && maint_status().online);
    CHECK(req.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_VER_MISMATCH);
    CHECK(req.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_QUIESCENT);
    CHECK(!(req.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_ACTIVE));
    check_sysfs_config("other.bin\n", "bad.eld\n", "1\n");
    puts("[VSPA PASS 4/6] Version mismatch fails closed with diagnostics; explicit degraded mode online");
}

static void test_vspa_mode_switches(void) {
    struct la9310_maint_reload_ex_req req = reload_request("phy.eld");
    CHECK(reload_ex(&req) == 0 && req.vspa_loaded);
    struct la9310_maint_reload_req legacy = {};
    CHECK(maint_ioctl(NULL, LA9310_MAINT_IOCTL_RELOAD, (unsigned long)&legacy) == 0);
    CHECK(maint_status().m4_flags & LA9310_VLINK_M4_FLAG_VSPA_ACTIVE);
    unsigned transfers = sim->transfers;
    req = reload_request("");
    CHECK(reload_ex(&req) == 0 && !req.vspa_loaded && !req.vspa_proto_ver);
    CHECK(sim->transfers == transfers && !vlink.current_vspa_fw[0]);
    check_sysfs_config("other.bin\n", "\n", "0\n");
    CHECK(req.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_QUIESCENT);
    CHECK(!(maint_status().host_flags & LA9310_VLINK_HOST_FLAG_VSPA_LOADED));
    req = reload_request("phy.eld");
    CHECK(reload_ex(&req) == 0 && req.vspa_loaded && sim->transfers == transfers + 4);
    CHECK(req.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_ACTIVE);
    /* BAR2 may expose only the ring window. Version diagnostics must then be zero. */
    sim->dev.mem_regions[LA9310_MEM_REGION_TCMU].size = SZ_64K;
    CHECK(reload_ex(&req) == 0 && req.vspa_loaded && !req.vspa_proto_ver);
    sim->dev.mem_regions[LA9310_MEM_REGION_TCMU].size = sizeof(sim->tcmu);
    puts("[VSPA PASS 5/6] Legacy reload retains PHY; extended reload switches active/quiescent/active");
}

static void test_vspa_dma_errors(void) {
    const u32 inject[] = {0xcc, 0xd0, 0xcc, 0xd0, 0xc8};
    for (unsigned i = 0; i < ARRAY_SIZE(inject); i++) {
        const u32 *regs = (const u32 *)(sim->ccsr + VSPA_CCSR_OFFSET);
        unsigned frees = sim->scratch_frees, aborts = sim->dma_aborts;
        bool timeout = inject[i] == 0xc8;
        sim->dma_failure = inject[i];
        sim->complete_with_error = i == 2 || i == 3;
        struct la9310_maint_reload_ex_req req = reload_request("phy.eld");
        CHECK(reload_ex(&req) == (timeout ? -ETIMEDOUT : -EIO));
        if (!timeout) {
            CHECK(req.vspa_load_ms < 500 && sim->dma_aborts == aborts + 1);
            CHECK(!ioread32(regs + DMA_XFRERR_STAT_REG_OFFSET));
            CHECK(!ioread32(regs + DMA_CFGERR_STAT_REG_OFFSET));
            CHECK(!ioread32(regs + DMA_COMP_STAT_REG_OFFSET));
        }
        CHECK(!maint_status().online && !sim->scratch && !vlink.scratch_bytes);
        CHECK(sim->scratch_frees == frees + 1);
        CHECK(!outbound_mask(sim->ccsr + PCIE_RHOM_DBI_BASE));
        CHECK(!(sim->pdev.cmd_reg & PCI_COMMAND_MASTER));
        sim->dma_failure = 0;
        sim->complete_with_error = false;
        CHECK(reload_ex(&req) == 0 && req.vspa_loaded && maint_status().online);
    }
    puts("[VSPA PASS 6/6] DMA errors with and without completion and timeout isolate and recover");
}

static void test_vspa_reloads(void) {
    struct inode ino = {0};
    struct file live = {0};
    struct la9310_maint_reload_ex_req req;
    struct la9310_vlink_status st;
    make_eld(&good, LA9310_PROTO_VERSION_MAJOR);
    req = reload_request("phy.eld");
    CHECK(reload_ex(&req) == 0);
    st = maint_status();
    CHECK(st.online && st.host_flags & LA9310_VLINK_HOST_FLAG_VSPA_LOADED);
    CHECK(req.vspa_loaded && req.vspa_proto_ver == (LA9310_PROTO_VERSION_MAJOR << 16));
    CHECK(req.m4_flags & LA9310_VLINK_M4_FLAG_VSPA_ACTIVE);
    CHECK(!st.bus_master_enabled && !st.outbound_active_mask && !st.msi_enabled);
    CHECK(!st.iqflood_bytes && !st.scratch_bytes && sim->transfers == 4 && sim->scratch_frees == 1);
    puts("[VSPA PASS 1/6] Four static DMA transfers, zeroed scratch, isolation before activation");

    check_sysfs_config(STRICT_FIRMWARE "\n", "phy.eld\n", "0\n");
    CHECK(vlink_open(&ino, &live) == 0);
    test_active_restart(&ino, &live);
    test_overlay_and_missing_images(&live);
    test_invalid_vspa_reloads(&live);
    CHECK(vlink_release(&ino, &live) == 0);
    puts("[VSPA PASS 3/6] Out-of-bank, unaligned and malformed images or requests preserve live epoch");

    test_vspa_version_mismatch();
    test_vspa_mode_switches();
    test_vspa_dma_errors();
    test_release_generation();
    test_m4_only_release();
    printf("[PREFLIGHT PASS] %u rejections each followed by live OM traffic\n", rejected_cases);
}

/* Exercise the staged images through both preflight and the DMA register model. */
static void check_toolchain_eld(const char *path) {
    struct vspa_image image = {};
    struct firmware fw;
    FILE *fp = fopen(path, "rb");
    CHECK(fp && !fseek(fp, 0, SEEK_END));
    long size = ftell(fp);
    CHECK(size > 0 && size <= SZ_256K && !fseek(fp, 0, SEEK_SET));
    u8 *bytes = malloc((size_t)size);
    CHECK(bytes && fread(bytes, 1, (size_t)size, fp) == (size_t)size);
    CHECK(!fclose(fp));
    fw = (struct firmware){(size_t)size, bytes};
    static const struct expected_section layout[] = {
        {VPRAM_BANK, 0, 0x2218, 0x2220}, {VDRAM_BANK, 0x80, 0x4a4, 0x990},
        {STACK_BANK, 0x3800, 0, 0x800}, {IDRAM_BANK, 0x4000, 0x1000, 0x1000}
    };
    image.fw = &fw;
    CHECK(validate_vspa_eld(&fw, &image) == 0);
    check_dma_contents(&image, layout, ARRAY_SIZE(layout));
    printf("[ELD PASS] %s (%ld bytes, %u static sections)\n", path, size, image.count);
    free(bytes);
}

static void wait_for_clock_request(sim_env_t *e) {
    struct la9310_ccsr_dcr *dcr = (struct la9310_ccsr_dcr *)(e->ccsr + DCR_OFFSET);
    while (*(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] !=
           LA9310_HOST_START_CLOCK_CONFIG) {
        usleep(500);
    }
}

static void start_supervisor(sim_env_t *e) {
    memset(e, 0, sizeof(*e));
    e->pm = (struct dev_pm_ops){sim_suspend, sim_resume};
    e->driver.pm = &e->pm;
    e->rc.of_node = &e->node;
    e->rc.driver = &e->driver;
    g_kshim_bridge.dev.parent = &e->rc;
    e->enumerated = true;
    e->rtx_ops.hw_ctx = e;
    e->rtx_ops.start_vspa = sim_phy_start;
    e->rtx_ops.stop_vspa = sim_phy_stop;
    e->rtx_ops.wait_vspa_boot_mbox1 = sim_phy_boot_mbox;
    e->rtx_ops.set_axiq_loopback = sim_set_loopback;
    e->rtx_ops.init_avi = sim_rtx_init_avi;
    e->rtx_ops.init_dcs = sim_rtx_init_dcs;
    e->rtx_ops.verify_vspa_quiescent = sim_rtx_verify_vspa;
    e->rtx_ops.quiesce_rf = sim_rtx_quiesce_rf;

    e->bus.number = 1;
    g_kshim_bridge.bus = &e->bus;
    e->pdev.bus = &e->bus;
    e->pdev.vendor = PCI_VENDOR_ID_FREESCALE;
    e->pdev.device = PCI_DEVICE_ID_LA9310;
    e->dev.dev = &e->pdev.dev;
    e->dev.pdev = &e->pdev;
    e->dev.mem_regions[LA9310_MEM_REGION_CCSR].vaddr = e->ccsr;
    e->dev.mem_regions[LA9310_MEM_REGION_CCSR].size = sizeof(e->ccsr);
    e->dev.mem_regions[LA9310_MEM_REGION_TCMU].vaddr = e->tcmu;
    e->dev.mem_regions[LA9310_MEM_REGION_TCMU].size = sizeof(e->tcmu);

    CHECK(la9310_vlink_mod_init() == 0);
    g_kshim_watched_maint_mutex = &g_maint_mutex;

    /* Bind simulated bound EP and boot initial session via recover_session(). */
    CHECK(pthread_create(&e->thr, NULL, sim_m4_thread, e) == 0);
    wait_for_clock_request(e);

    down_write(&vlink.io_rwsem);
    cache_controller(&e->pdev);
    vlink.la9310_dev = &e->dev;
    vlink.pdev = &e->pdev;
    vlink.vlink_mmio = e->tcmu + LA9310_VLINK_TCMU_OFFSET;
    vlink.dbi_mmio = e->ccsr + PCIE_RHOM_DBI_BASE;
    CHECK(recover_session() == 0);
    up_write(&vlink.io_rwsem);
    start_monitor();
}

static void test_healthy_monitor(void) {
    /* ---- TEST 1: Healthy monitor NEVER touches g_maint_mutex & zero spurious -EBUSY ---- */
    atomic_store(&g_kshim_maint_lock_calls, 0);
    for (int i = 0; i < 50; ++i) {
        vlink_monitor_work_fn(&vlink.monitor_work.work);
    }
    CHECK(atomic_load(&g_kshim_maint_lock_calls) == 0);

    /* Simulate g_maint_mutex held ONLY if a healthy poll incorrectly tried to take it,
     * and verify sole vlink_open/release loops succeed 200/200 times alongside healthy polls. */
    struct inode ino = {0};
    for (int i = 0; i < 200; ++i) {
        struct file f = {0};
        vlink_monitor_work_fn(&vlink.monitor_work.work);
        CHECK(vlink_open(&ino, &f) == 0);
        if (i == 0)
            exchange_om_over_fh(&f, 10);
        CHECK(vlink_release(&ino, &f) == 0);
    }
    printf("[SUPERVISOR PASS 1/5] Healthy monitor: 0 g_maint_mutex touches, 200/200 clean opens\n");
}

static void test_autonomous_restart(sim_env_t *e, struct inode *ino, struct file *live) {
    /* ---- TEST 2: Independent autonomous M4 restart with ZERO userspace open ---- */
    struct file old_f1 = {0};
    CHECK(vlink_open(ino, &old_f1) == 0);
    exchange_om_over_fh(&old_f1, 11);
    struct la9310_vlink_status st_before = maint_status();
    CHECK(st_before.online == 1);

    int prev_boots = atomic_load(&e->restart_count);
    atomic_store(&e->req_restart, 1);
    wait_for_clock_request(e);

    /* Drive driver-owned monitor with ZERO userspace opens! */
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    CHECK(atomic_load(&e->restart_count) == prev_boots + 1);

    /* BEFORE any new stream open, verified new epoch MUST already be online! */
    struct la9310_vlink_status st_after_restart = maint_status();
    CHECK(st_after_restart.online == 1);
    CHECK(st_after_restart.epoch > st_before.epoch);
    CHECK(st_after_restart.m4_state == LA9310_VLINK_STATE_ACTIVE);

    /* Old handle held across autonomous restart MUST fail with -EIO! */
    char tmp[8];
    loff_t pos = 0;
    CHECK(vlink_read(&old_f1, tmp, sizeof(tmp), &pos) == -EIO);
    CHECK(vlink_write(&old_f1, tmp, 1, &pos) == -EIO);
    CHECK(vlink_release(ino, &old_f1) == 0);

    /* Replacement open immediately exchanges fresh OM on new epoch. */
    CHECK(vlink_open(ino, live) == 0);
    exchange_om_over_fh(live, 12);
    printf("[SUPERVISOR PASS 2/5] Independent M4 restart (0 opens): epoch %u->%u online before reopen, old -EIO, fresh OM OK\n",
           st_before.epoch, st_after_restart.epoch);
}

static void test_late_first_om(sim_env_t *e, struct inode *ino, struct file *live) {
    char tmp[8];
    loff_t pos = 0;
    /* ---- TEST 3: Autonomous restart WITH late first-OM timeout -> bounded ACTIVE retry ---- */
    /* Speed up virtual ktime by 20x during timeout subtests so 1s deadline completes in ~50ms! */
    atomic_store(&g_kshim_time_scale, 20);
    struct la9310_vlink_status st_pre_late = maint_status();
    atomic_store(&e->drop_om_count, 1); /* Drop first OM on epoch E+1 so verify_first_om times out! */
    atomic_store(&e->req_restart, 1);
    wait_for_clock_request(e);

    /* First monitor pass: completes clock handshake, M4 reaches ACTIVE, first OM times out -> MUST stay offline! */
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    struct la9310_vlink_status st_mid = maint_status();
    CHECK(st_mid.online == 0);
    CHECK(ioread32(&ctrl(vlink.vlink_mmio)->m4_state) == LA9310_VLINK_STATE_ACTIVE);
    CHECK(READ_ONCE(vlink.recover_retries) == 1);
    CHECK(atomic_load(&vlink.monitor_work.last_delay) == VLINK_MONITOR_RETRY_BACKOFF_MS);
    CHECK(vlink_read(live, tmp, sizeof(tmp), &pos) == -EIO);

    /* Second monitor pass (still ZERO userspace opens!): retries ACTIVE peer via 2-phase PARK->ACTIVE + first OM! */
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    struct la9310_vlink_status st_recovered = maint_status();
    CHECK(st_recovered.online == 1);
    CHECK(st_recovered.epoch > st_pre_late.epoch + 1);
    CHECK(st_recovered.m4_state == LA9310_VLINK_STATE_ACTIVE);
    CHECK(READ_ONCE(vlink.recover_retries) == 0);

    /* Old handle STILL -EIO; fresh handle works immediately! */
    CHECK(vlink_read(live, tmp, sizeof(tmp), &pos) == -EIO);
    CHECK(vlink_release(ino, live) == 0);
    *live = (struct file){0};
    CHECK(vlink_open(ino, live) == 0);
    exchange_om_over_fh(live, 13);
    printf("[SUPERVISOR PASS 3/5] Late-first-OM timeout left M4 ACTIVE offline -> retry parked/rebased epoch %u->%u online before reopen, old -EIO, fresh OM OK\n",
           st_pre_late.epoch, st_recovered.epoch);
}

static void test_wedged_peer(sim_env_t *e, struct inode *ino, struct file *live) {
    char tmp[8];
    loff_t pos = 0;
    /* ---- TEST 4: Wedged ACTIVE peer hits bounded retry cap; fresh START_CLOCK_CONFIG resets cap ---- */
    atomic_store(&e->wedge_active, 1);
    down_write(&vlink.io_rwsem);
    invalidate_io();
    up_write(&vlink.io_rwsem);

    for (int i = 0; i < VLINK_MONITOR_MAX_ACTIVE_RETRIES + 3; ++i) {
        vlink_monitor_work_fn(&vlink.monitor_work.work);
    }
    CHECK(maint_status().online == 0);
    CHECK(READ_ONCE(vlink.recover_retries) == VLINK_MONITOR_MAX_ACTIVE_RETRIES);
    /* Further polls while still wedged do NOT touch g_maint_mutex! */
    atomic_store(&g_kshim_maint_lock_calls, 0);
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    CHECK(atomic_load(&g_kshim_maint_lock_calls) == 0);

    /* Unwedge via fresh autonomous restart -> cap resets and peer comes back online! */
    atomic_store(&e->wedge_active, 0);
    atomic_store(&e->req_restart, 1);
    wait_for_clock_request(e);
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    CHECK(maint_status().online == 1);
    CHECK(READ_ONCE(vlink.recover_retries) == 0);
    CHECK(vlink_read(live, tmp, sizeof(tmp), &pos) == -EIO);
    CHECK(vlink_release(ino, live) == 0);
    printf("[SUPERVISOR PASS 4/5] Wedged ACTIVE peer capped at %u retries (0 subsequent maint locks), recovered on fresh START_CLOCK_CONFIG\n",
           VLINK_MONITOR_MAX_ACTIVE_RETRIES);
}

static void test_retained_pm(sim_env_t *e) {
    struct inode ino = {0};
    char tmp[8];
    loff_t pos = 0;
    /* ---- TEST 5: Retained-state PM suspend/resume ---- */
    atomic_store(&g_kshim_time_scale, 1);
    struct file pm_old = {0};
    CHECK(vlink_open(&ino, &pm_old) == 0);
    exchange_om_over_fh(&pm_old, 14);
    int rtx_inits_before = atomic_load(&e->rtx_init_count);
    int rtx_quiesce_before = atomic_load(&e->rtx_quiesce_count);
    u32 q_ack_before = READ_ONCE(vlink.rf_quiesce_ack_count);
    u32 ep_before_pm = maint_status().epoch;

    CHECK(la9310_vlink_quiesce_and_invalidate(&e->pdev) == 0);
    CHECK(atomic_load(&e->rtx_quiesce_count) == rtx_quiesce_before + 1);
    CHECK(READ_ONCE(vlink.rf_quiesce_ack_count) == q_ack_before + 1);
    CHECK(vlink_read(&pm_old, tmp, sizeof(tmp), &pos) == -EIO);

    CHECK(la9310_vlink_resume(&e->pdev) == 0);
    CHECK(atomic_load(&e->rtx_init_count) == rtx_inits_before + 1);
    struct la9310_vlink_status st_pm = maint_status();
    CHECK(st_pm.online == 1);
    CHECK(st_pm.epoch > ep_before_pm);
    CHECK(vlink_read(&pm_old, tmp, sizeof(tmp), &pos) == -EIO);
    CHECK(vlink_release(&ino, &pm_old) == 0);

    struct file pm_new = {0};
    CHECK(vlink_open(&ino, &pm_new) == 0);
    exchange_om_over_fh(&pm_new, 15);
    CHECK(vlink_release(&ino, &pm_new) == 0);
    printf("[SUPERVISOR PASS 5/5] Retained-state PM suspend/resume: epoch %u->%u, rtx re-init OK, old -EIO, fresh OM OK\n",
           ep_before_pm, st_pm.epoch);
}

int main(int argc, char **argv) {
    sim_env_t *e = calloc(1, sizeof(*e));
    CHECK(e != NULL);

    sim = e;
    test_release_ids();
    test_resident_layout();
    for (int i = 1; i < argc; i++)
        check_toolchain_eld(argv[i]);

    struct inode ino = {0};
    struct file live = {0};
    start_supervisor(e);
    test_healthy_monitor();
    test_autonomous_restart(e, &ino, &live);
    test_late_first_om(e, &ino, &live);
    test_wedged_peer(e, &ino, &live);
    test_retained_pm(e);
    test_mode_flags();
    test_vspa_reloads();

    /* Teardown */
    la9310_vlink_remove(&e->dev);
    la9310_vlink_mod_exit();
    atomic_store(&e->stop, 1);
    pthread_join(e->thr, NULL);
    free(e);
    return 0;
}
