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

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

typedef struct {
    uint8_t ccsr[0x4000];
    uint8_t tcmu[SZ_64K];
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

static int sim_rtx_init_dcs(void *ctx) {
    sim_env_t *e = (sim_env_t *)ctx;
    atomic_fetch_add(&e->rtx_init_count, 1);
    return 0;
}
static int sim_rtx_verify_vspa(void *ctx) {
    (void)ctx;
    return 1;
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
static int sim_pt_cb(void *ctx, uint16_t seq, const uint8_t *rx, uint16_t rx_len, uint8_t *tx,
                     uint16_t tx_cap, uint16_t *tx_len) {
    sim_env_t *e = (sim_env_t *)ctx;
    (void)seq;
    return m4_om_agent_transform_payload(&e->om, rx, rx_len, tx, tx_cap, tx_len);
}
static int sim_tx_cb(void *ctx, const uint8_t *data, size_t len) {
    sim_env_t *e = (sim_env_t *)ctx;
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
    m4_proto_cfg_t pcfg = {NULL, sim_pt_cb, e};
    CHECK(m4_proto_init_ex(&e->proto, &pcfg, sim_tx_cb, NULL) == M4_PROTO_OK);
    CHECK(m4_vlink_init(&e->vlink_ad, reg, LA9310_VLINK_M4_REQUIRED_FLAGS, NULL) == M4_PROTO_OK);
    *(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] =
        LA9310_HOST_START_DRIVER_INIT;
    __sync_synchronize();
    atomic_fetch_add(&e->restart_count, 1);
}

static void *sim_m4_thread(void *arg) {
    sim_env_t *e = (sim_env_t *)arg;
    uint8_t rx_buf[LA9310_VLINK_RING_SIZE];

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
            m4_proto_reset(&e->proto);
            q_rc = m4_rtx_ctrl_quiesce(&e->rtx);
            (void)m4_vlink_enter_quiesced(&e->vlink_ad, q_rc == M4_PROTO_OK ? 1 : 0);
            usleep(1000);
            continue;
        } else if (ep_rc == (int)M4_VLINK_EVT_PARK_REQ) {
            m4_proto_reset(&e->proto);
            (void)m4_vlink_enter_parked(&e->vlink_ad);
            continue;
        } else if (ep_rc == (int)M4_VLINK_EVT_RESUME_REQ) {
            m4_proto_reset(&e->proto);
            CHECK(m4_rtx_ctrl_init(&e->rtx, &e->rtx_ops) == M4_PROTO_OK);
            (void)m4_vlink_enter_parked(&e->vlink_ad);
            continue;
        } else if (ep_rc == (int)M4_VLINK_EVT_EPOCH) {
            (void)m4_proto_set_session_epoch(&e->proto, new_epoch);
        }

        if (m4_vlink_is_active(&e->vlink_ad)) {
            if (m4_proto_has_pending_tx(&e->proto))
                (void)m4_proto_pump_tx(&e->proto);
            size_t peeked = m4_vlink_peek_rx(&e->vlink_ad, rx_buf, sizeof(rx_buf));
            if (peeked > 0) {
                int drops = atomic_load(&e->drop_om_count);
                if (drops > 0 && atomic_compare_exchange_strong(&e->drop_om_count, &drops, drops - 1)) {
                    /* Consume the first OM request without replying to trigger verify_first_om timeout! */
                    (void)m4_vlink_consume_rx(&e->vlink_ad, peeked);
                } else {
                    size_t consumed = 0;
                    (void)m4_proto_feed_bytes_ex(&e->proto, rx_buf, peeked, &consumed);
                    if (consumed > 0)
                        (void)m4_vlink_consume_rx(&e->vlink_ad, consumed);
                }
            }
            m4_vlink_update_status(&e->vlink_ad, e->om.last_uptime_ms,
                                   m4_proto_has_pending_tx(&e->proto));
        }
        usleep(500);
    }
    return NULL;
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

int main(void) {
    sim_env_t *e = calloc(1, sizeof(*e));
    CHECK(e != NULL);

    e->rtx_ops.hw_ctx = e;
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
    struct la9310_ccsr_dcr *dcr = (struct la9310_ccsr_dcr *)(e->ccsr + DCR_OFFSET);
    while (*(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] !=
           LA9310_HOST_START_CLOCK_CONFIG) {
        usleep(500);
    }

    down_write(&vlink.io_rwsem);
    vlink.la9310_dev = &e->dev;
    vlink.pdev = &e->pdev;
    vlink.vlink_mmio = e->tcmu + LA9310_VLINK_TCMU_OFFSET;
    vlink.dbi_mmio = e->ccsr + PCIE_RHOM_DBI_BASE;
    CHECK(recover_session() == 0);
    up_write(&vlink.io_rwsem);
    start_monitor();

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

    /* ---- TEST 2: Independent autonomous M4 restart with ZERO userspace open ---- */
    struct file old_f1 = {0};
    CHECK(vlink_open(&ino, &old_f1) == 0);
    exchange_om_over_fh(&old_f1, 11);
    struct la9310_vlink_status st_before = maint_status();
    CHECK(st_before.online == 1);

    int prev_boots = atomic_load(&e->restart_count);
    atomic_store(&e->req_restart, 1);
    while (*(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] !=
           LA9310_HOST_START_CLOCK_CONFIG) {
        usleep(500);
    }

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
    CHECK(vlink_release(&ino, &old_f1) == 0);

    /* Replacement open immediately exchanges fresh OM on new epoch. */
    struct file new_f1 = {0};
    CHECK(vlink_open(&ino, &new_f1) == 0);
    exchange_om_over_fh(&new_f1, 12);
    printf("[SUPERVISOR PASS 2/5] Independent M4 restart (0 opens): epoch %u->%u online before reopen, old -EIO, fresh OM OK\n",
           st_before.epoch, st_after_restart.epoch);

    /* ---- TEST 3: Autonomous restart WITH late first-OM timeout -> bounded ACTIVE retry ---- */
    /* Speed up virtual ktime by 20x during timeout subtests so 1s deadline completes in ~50ms! */
    atomic_store(&g_kshim_time_scale, 20);
    struct la9310_vlink_status st_pre_late = maint_status();
    atomic_store(&e->drop_om_count, 1); /* Drop first OM on epoch E+1 so verify_first_om times out! */
    atomic_store(&e->req_restart, 1);
    while (*(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] !=
           LA9310_HOST_START_CLOCK_CONFIG) {
        usleep(500);
    }

    /* First monitor pass: completes clock handshake, M4 reaches ACTIVE, first OM times out -> MUST stay offline! */
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    struct la9310_vlink_status st_mid = maint_status();
    CHECK(st_mid.online == 0);
    CHECK(ioread32(&ctrl(vlink.vlink_mmio)->m4_state) == LA9310_VLINK_STATE_ACTIVE);
    CHECK(READ_ONCE(vlink.recover_retries) == 1);
    CHECK(atomic_load(&vlink.monitor_work.last_delay) == VLINK_MONITOR_RETRY_BACKOFF_MS);
    CHECK(vlink_read(&new_f1, tmp, sizeof(tmp), &pos) == -EIO);

    /* Second monitor pass (still ZERO userspace opens!): retries ACTIVE peer via 2-phase PARK->ACTIVE + first OM! */
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    struct la9310_vlink_status st_recovered = maint_status();
    CHECK(st_recovered.online == 1);
    CHECK(st_recovered.epoch > st_pre_late.epoch + 1);
    CHECK(st_recovered.m4_state == LA9310_VLINK_STATE_ACTIVE);
    CHECK(READ_ONCE(vlink.recover_retries) == 0);

    /* Old handle STILL -EIO; fresh handle works immediately! */
    CHECK(vlink_read(&new_f1, tmp, sizeof(tmp), &pos) == -EIO);
    CHECK(vlink_release(&ino, &new_f1) == 0);
    struct file new_f2 = {0};
    CHECK(vlink_open(&ino, &new_f2) == 0);
    exchange_om_over_fh(&new_f2, 13);
    printf("[SUPERVISOR PASS 3/5] Late-first-OM timeout left M4 ACTIVE offline -> retry parked/rebased epoch %u->%u online before reopen, old -EIO, fresh OM OK\n",
           st_pre_late.epoch, st_recovered.epoch);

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
    while (*(volatile u32 *)&dcr->scratchrw[LA9310_BOOT_HSHAKE_SCRATCH_REG] !=
           LA9310_HOST_START_CLOCK_CONFIG) {
        usleep(500);
    }
    vlink_monitor_work_fn(&vlink.monitor_work.work);
    CHECK(maint_status().online == 1);
    CHECK(READ_ONCE(vlink.recover_retries) == 0);
    CHECK(vlink_read(&new_f2, tmp, sizeof(tmp), &pos) == -EIO);
    CHECK(vlink_release(&ino, &new_f2) == 0);
    printf("[SUPERVISOR PASS 4/5] Wedged ACTIVE peer capped at %u retries (0 subsequent maint locks), recovered on fresh START_CLOCK_CONFIG\n",
           VLINK_MONITOR_MAX_ACTIVE_RETRIES);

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

    /* Teardown */
    la9310_vlink_remove(&e->dev);
    la9310_vlink_mod_exit();
    atomic_store(&e->stop, 1);
    pthread_join(e->thr, NULL);
    free(e);
    return 0;
}
