#ifndef KSHIM_ALL_H
#define KSHIM_ALL_H

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define __iomem
#define __user
#define __init
#define __must_check
#define THIS_MODULE ((void *)0)
#define CAP_SYS_ADMIN 21
#define GFP_KERNEL 0
#define O_NONBLOCK 04000
#define U32_MAX UINT32_MAX
#define SZ_64K 65536u
#define SZ_256K 262144u
#define BIT(n) (1u << (n))
#define MISC_DYNAMIC_MINOR 255
#define EPOLLIN 0x0001u
#define EPOLLOUT 0x0004u
#define EPOLLERR 0x0008u
#define EPOLLHUP 0x0010u
#define EPOLLRDNORM 0x0040u
#define EPOLLWRNORM 0x0100u
#define PCI_COMMAND 0x04
#define PCI_COMMAND_MASTER 0x0004
#define PCI_MSI_FLAGS 0x02
#define PCI_MSI_FLAGS_ENABLE 0x0001
#define PCI_MSIX_FLAGS 0x02
#define PCI_MSIX_FLAGS_ENABLE 0x8000
#define PCI_VENDOR_ID_FREESCALE 0x1957
#define PCI_DEVICE_ID_LA9310 0x1c12
#define PCI_DEVICE_ID_LA9310_DISABLE_CIP 0x1c13
#define FIRMWARE_NAME_SIZE 100
#define FIRMWARE_RTOS "la9310.bin"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef unsigned long long u64;
typedef long long s64;
typedef long long ktime_t;
typedef unsigned long long dma_addr_t;
typedef uint32_t __u32;
typedef unsigned int __poll_t;

#define min(x, y) ((x) < (y) ? (x) : (y))
#define min_t(type, x, y) ((type)(x) < (type)(y) ? (type)(x) : (type)(y))
#define lower_32_bits(n) ((u32)((n) & 0xffffffffULL))
#define upper_32_bits(n) ((u32)(((n) >> 16) >> 16))
#define READ_ONCE(x) (*(const volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, val) do { *(volatile typeof(x) *)&(x) = (val); } while (0)
#define mb() __sync_synchronize()
#define wmb() __sync_synchronize()
#define rmb() __sync_synchronize()
#define dma_rmb() __sync_synchronize()
#define dma_wmb() __sync_synchronize()

#define module_param(name, type, perm)
#define MODULE_PARM_DESC(name, desc)
typedef size_t resource_size_t;
struct cdev { int unused; };
struct list_head { struct list_head *next, *prev; };
struct completion { int unused; };
#define le16_to_cpu(v) le16toh(v)
#define le32_to_cpu(v) le32toh(v)
#define ALIGN(v, a) (((v) + (a) - 1) & ~((a) - 1))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
struct attribute { const char *name; unsigned int mode; };
struct device;
struct device_attribute {
    struct attribute attr;
    ssize_t (*show)(struct device *, struct device_attribute *, char *);
};
#define DEVICE_ATTR_RO(name) struct device_attribute dev_attr_##name = { { #name, 0444 }, name##_show }
#define ATTRIBUTE_GROUPS(name) static const struct attribute ** const name##_groups[] = { (const struct attribute **)name##_attrs, NULL }
#define dev_err(dev, fmt, ...) ((void)(dev))
#define dev_info(dev, fmt, ...) ((void)(dev))
#define pr_crit(fmt, ...) ((void)0)

typedef struct { _Atomic int v; } atomic_t;
static inline int atomic_read(const atomic_t *a) { return atomic_load_explicit(&a->v, memory_order_relaxed); }
static inline int atomic_read_acquire(const atomic_t *a) { return atomic_load_explicit(&a->v, memory_order_acquire); }
static inline void atomic_set(atomic_t *a, int v) { atomic_store_explicit(&a->v, v, memory_order_relaxed); }
static inline void atomic_set_release(atomic_t *a, int v) { atomic_store_explicit(&a->v, v, memory_order_release); }
static inline void atomic_inc(atomic_t *a) { atomic_fetch_add_explicit(&a->v, 1, memory_order_acq_rel); }

struct mutex { pthread_mutex_t m; _Atomic int locked; };
#define DEFINE_MUTEX(name) struct mutex name = { PTHREAD_MUTEX_INITIALIZER, 0 }
static inline void mutex_init(struct mutex *m) { pthread_mutex_init(&m->m, NULL); atomic_store(&m->locked, 0); }
extern _Atomic unsigned int g_kshim_maint_lock_calls;
extern struct mutex *g_kshim_watched_maint_mutex;
static inline void mutex_lock(struct mutex *m) {
    if (m == g_kshim_watched_maint_mutex) atomic_fetch_add(&g_kshim_maint_lock_calls, 1);
    pthread_mutex_lock(&m->m); atomic_store(&m->locked, 1);
}
static inline int mutex_lock_interruptible(struct mutex *m) { mutex_lock(m); return 0; }
static inline int mutex_trylock(struct mutex *m) {
    if (m == g_kshim_watched_maint_mutex) atomic_fetch_add(&g_kshim_maint_lock_calls, 1);
    if (pthread_mutex_trylock(&m->m) == 0) { atomic_store(&m->locked, 1); return 1; }
    return 0;
}
static inline void mutex_unlock(struct mutex *m) { atomic_store(&m->locked, 0); pthread_mutex_unlock(&m->m); }
static inline bool mutex_is_locked(struct mutex *m) { return atomic_load(&m->locked) != 0; }

struct rw_semaphore { pthread_rwlock_t rw; };
static inline void init_rwsem(struct rw_semaphore *s) { pthread_rwlock_init(&s->rw, NULL); }
static inline void down_read(struct rw_semaphore *s) { pthread_rwlock_rdlock(&s->rw); }
static inline int down_read_trylock(struct rw_semaphore *s) { return pthread_rwlock_tryrdlock(&s->rw) == 0 ? 1 : 0; }
static inline void up_read(struct rw_semaphore *s) { pthread_rwlock_unlock(&s->rw); }
static inline void down_write(struct rw_semaphore *s) { pthread_rwlock_wrlock(&s->rw); }
static inline int down_write_trylock(struct rw_semaphore *s) { return pthread_rwlock_trywrlock(&s->rw) == 0 ? 1 : 0; }
static inline void up_write(struct rw_semaphore *s) { pthread_rwlock_unlock(&s->rw); }

typedef struct { pthread_mutex_t m; } spinlock_t;
static inline void spin_lock_init(spinlock_t *l) { pthread_mutex_init(&l->m, NULL); }
static inline void spin_lock_bh(spinlock_t *l) { pthread_mutex_lock(&l->m); }
static inline void spin_unlock_bh(spinlock_t *l) { pthread_mutex_unlock(&l->m); }

typedef struct {
    pthread_mutex_t m;
    pthread_cond_t cv;
    _Atomic int waiters;
} wait_queue_head_t;
static inline void init_waitqueue_head(wait_queue_head_t *q) {
    pthread_mutex_init(&q->m, NULL);
    pthread_cond_init(&q->cv, NULL);
    atomic_store(&q->waiters, 0);
}
static inline bool waitqueue_active(wait_queue_head_t *q) { return atomic_load(&q->waiters) > 0; }
static inline void wake_up_all(wait_queue_head_t *q) {
    pthread_mutex_lock(&q->m);
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->m);
}
struct timer_list { void (*fn)(struct timer_list *); _Atomic int armed; };
extern struct timer_list *g_kshim_timer;
static inline void timer_setup(struct timer_list *t, void (*fn)(struct timer_list *), unsigned int f) {
    (void)f;
    t->fn = fn;
    atomic_store(&t->armed, 0);
    g_kshim_timer = t;
}
static inline void timer_reduce(struct timer_list *t, unsigned long exp) { (void)exp; atomic_store(&t->armed, 1); }
static inline void del_timer_sync(struct timer_list *t) { atomic_store(&t->armed, 0); }
#define wait_event_interruptible(wq, cond) ({ \
    int __rc = 0; \
    atomic_fetch_add(&(wq).waiters, 1); \
    while (!(cond)) { \
        usleep(1000); \
        if (g_kshim_timer && atomic_exchange(&g_kshim_timer->armed, 0) && g_kshim_timer->fn) \
            g_kshim_timer->fn(g_kshim_timer); \
    } \
    atomic_fetch_sub(&(wq).waiters, 1); \
    __rc; \
})
#define jiffies 0UL
static inline unsigned long msecs_to_jiffies(unsigned int m) { return m; }

struct work_struct { void (*fn)(struct work_struct *); };
struct delayed_work { struct work_struct work; _Atomic int pending; _Atomic unsigned int last_delay; };
#define INIT_DELAYED_WORK(dw, f) do { (dw)->work.fn = (f); atomic_store(&(dw)->pending, 0); atomic_store(&(dw)->last_delay, 0); } while (0)
static inline bool schedule_delayed_work(struct delayed_work *dw, unsigned long d) {
    atomic_store(&dw->last_delay, (unsigned int)d);
    atomic_store(&dw->pending, 1);
    return true;
}
static inline bool cancel_delayed_work_sync(struct delayed_work *dw) {
    atomic_store(&dw->pending, 0);
    return true;
}

extern _Atomic int64_t g_kshim_time_scale;
static inline ktime_t ktime_get_boottime(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    int64_t sc = atomic_load(&g_kshim_time_scale);
    return (sc > 1) ? ns * sc : ns;
}
static inline u64 ktime_get_boottime_ns(void) { return (u64)ktime_get_boottime(); }
static inline ktime_t ktime_add_ms(ktime_t kt, u64 ms) { return kt + (ktime_t)(ms * 1000000ULL); }
static inline s64 ktime_ms_delta(ktime_t later, ktime_t earlier) { return (later - earlier) / 1000000LL; }
static inline s64 ktime_us_delta(ktime_t later, ktime_t earlier) { return (later - earlier) / 1000LL; }
static inline void usleep_range(unsigned long lo, unsigned long hi) { (void)hi; usleep((useconds_t)(lo < 1000 ? lo : 1000)); }

static inline u8 ioread8(const volatile void __iomem *p) { return *(const volatile u8 *)p; }
static inline u32 ioread32(const volatile void __iomem *p) { return *(const volatile u32 *)p; }
static inline void iowrite8(u8 v, volatile void __iomem *p) { *(volatile u8 *)p = v; }
void iowrite32(u32 v, volatile void __iomem *p);

static inline void *kcalloc(size_t n, size_t sz, int gfp) { (void)gfp; return calloc(n, sz); }
static inline void *kzalloc(size_t sz, int gfp) { (void)gfp; return calloc(1, sz); }
static inline void *kmalloc(size_t sz, int gfp) { (void)gfp; return malloc(sz); }
static inline void *kmemdup(const void *src, size_t sz, int gfp) {
    void *copy = kmalloc(sz, gfp);
    if (copy)
        memcpy(copy, src, sz);
    return copy;
}
static inline void kfree(const void *p) { free((void *)p); }
static inline size_t strscpy(char *dst, const char *src, size_t sz) {
    size_t n = strlen(src);
    if (sz == 0) return 0;
    if (n >= sz) n = sz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return n;
}
static inline unsigned long copy_to_user(void __user *to, const void *from, unsigned long n) { memcpy(to, from, n); return 0; }
static inline unsigned long copy_from_user(void *to, const void __user *from, unsigned long n) { memcpy(to, from, n); return 0; }
#define get_user(x, ptr) ((x) = *(ptr), 0)

struct device;
struct device_node { int dummy; };
struct dev_pm_ops { int (*suspend_noirq)(struct device *); int (*resume_noirq)(struct device *); };
struct device_driver { const struct dev_pm_ops *pm; };
struct device { struct device *parent; struct device_node *of_node; struct device_driver *driver; };
struct pci_bus { struct device dev; u8 number; };
struct pci_host_bridge { struct device dev; struct pci_bus *bus; };
struct pci_dev {
    struct device dev;
    struct pci_bus *bus;
    u16 vendor, device;
    u8 devfn;
    u8 msi_cap, msix_cap;
    u16 cmd_reg;
    bool offline;
};
struct firmware { size_t size; const u8 *data; };
struct inode { int dummy; };
struct file { unsigned int f_flags; void *private_data; };
struct vm_area_struct { int dummy; };
struct poll_table_struct { int dummy; };
typedef struct poll_table_struct poll_table;
struct file_operations {
    void *owner;
    int (*open)(struct inode *, struct file *);
    int (*release)(struct inode *, struct file *);
    ssize_t (*read)(struct file *, char __user *, size_t, loff_t *);
    ssize_t (*write)(struct file *, const char __user *, size_t, loff_t *);
    __poll_t (*poll)(struct file *, poll_table *);
    int (*mmap)(struct file *, struct vm_area_struct *);
    long (*unlocked_ioctl)(struct file *, unsigned int, unsigned long);
    long (*compat_ioctl)(struct file *, unsigned int, unsigned long);
    loff_t (*llseek)(struct file *, loff_t, int);
};
struct miscdevice { int minor; const char *name; const struct file_operations *fops; const void *groups; unsigned short mode; };

static inline struct device *get_device(struct device *d) { return d; }
static inline void put_device(struct device *d) { (void)d; }
static inline void device_lock(struct device *d) { (void)d; }
static inline void device_unlock(struct device *d) { (void)d; }
static inline bool device_is_registered(struct device *d) { return d != NULL; }
static inline struct pci_dev *pci_dev_get(struct pci_dev *p) { return p; }
static inline void pci_dev_put(struct pci_dev *p) { (void)p; }
static inline bool pci_channel_offline(const struct pci_dev *p) { return !p || p->offline; }
static inline int pci_read_config_word(struct pci_dev *p, int where, u16 *val) {
    *val = (where == PCI_COMMAND) ? p->cmd_reg : 0;
    return 0;
}
static inline void pci_set_master(struct pci_dev *p) { p->cmd_reg |= PCI_COMMAND_MASTER; }
static inline void pci_clear_master(struct pci_dev *p) { p->cmd_reg &= ~PCI_COMMAND_MASTER; }
static inline bool pci_wait_for_pending_transaction(struct pci_dev *p) { (void)p; return true; }
static inline bool pci_dev_msi_enabled(struct pci_dev *p) { (void)p; return false; }
extern struct pci_host_bridge g_kshim_bridge;
static inline struct pci_host_bridge *pci_find_host_bridge(struct pci_bus *b) { (void)b; return &g_kshim_bridge; }
static inline int pci_domain_nr(struct pci_bus *b) { (void)b; return 0; }
static inline void pci_lock_rescan_remove(void) {}
static inline void pci_unlock_rescan_remove(void) {}
struct pci_dev *pci_get_domain_bus_and_slot(int d, unsigned int b, unsigned int df);
void pci_stop_and_remove_bus_device(struct pci_dev *p);
unsigned int pci_rescan_bus(struct pci_bus *b);
unsigned long pci_resource_len(struct pci_dev *p, int bar);
static inline int pci_enable_device_mem(struct pci_dev *p) { (void)p; return 0; }
static inline void pci_disable_device(struct pci_dev *p) { (void)p; }
void __iomem *pci_iomap(struct pci_dev *p, int bar, unsigned long max);
static inline void pci_iounmap(struct pci_dev *p, void __iomem *addr) { (void)p; (void)addr; }
static inline bool of_device_is_compatible(const struct device_node *n, const char *c) { return n && !strcmp(c, "fsl,imx8mp-pcie"); }
static inline int of_get_named_gpio(struct device_node *n, const char *p, int i) { (void)p; (void)i; return n ? 0 : -1; }
static inline bool gpio_is_valid(int g) { return g >= 0; }
void *dma_alloc_coherent(struct device *d, size_t sz, dma_addr_t *h, int gfp);
void dma_free_coherent(struct device *d, size_t sz, void *p, dma_addr_t h);
static inline bool try_module_get(void *m) { (void)m; return true; }
static inline void module_put(void *m) { (void)m; }
int request_firmware_direct(const struct firmware **fw, const char *name, struct device *d);
void release_firmware(const struct firmware *fw);
static inline void lock_system_sleep(void) {}
static inline void unlock_system_sleep(void) {}
static inline bool capable(int cap) { (void)cap; return true; }
static inline int stream_open(struct inode *i, struct file *f) { (void)i; (void)f; return 0; }
static inline int nonseekable_open(struct inode *i, struct file *f) { (void)i; (void)f; return 0; }
static inline loff_t no_llseek(struct file *f, loff_t o, int w) { (void)f; (void)o; (void)w; return -ESPIPE; }
static inline long compat_ptr_ioctl(struct file *f, unsigned int c, unsigned long a) { (void)f; (void)c; (void)a; return -ENOTTY; }
static inline void poll_wait(struct file *f, wait_queue_head_t *q, poll_table *p) { (void)f; (void)q; (void)p; }
static inline int misc_register(struct miscdevice *m) { (void)m; return 0; }
static inline void misc_deregister(struct miscdevice *m) { (void)m; }
#define sysfs_emit(buf, fmt, ...) snprintf((buf), 4096, (fmt), __VA_ARGS__)

#endif
