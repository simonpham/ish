#define DEFAULT_CHANNEL instr
#include "debug.h"
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include "asbestos/asbestos.h"
#include "asbestos/gen.h"
#include "asbestos/frame.h"
#ifdef ISH_JIT
#include "asbestos/guest-arm64/jit.h"
__thread struct fiber_frame *jit_active_frame;
#endif
#include "emu/cpu.h"
#include "emu/interrupt.h"
#include "emu/tlb.h"
#include "kernel/memory.h"
#include "kernel/fs.h"
#include "util/list.h"
#ifdef GUEST_ARM64
#include "kernel/native_offload.h"
#endif

// Thread-local recovery state for JIT crash handling.
// When a host SIGSEGV occurs inside JIT code (due to a stale TLB pointer
// from a concurrent CoW), the signal handler redirects PC to
// jit_crash_trampoline via ucontext, which returns INT_GPF to the
// dispatch loop. handle_interrupt resolves via mem_ptr (CoW/GROWSDOWN).
//
// This avoids the overhead of _setjmp on every block entry (~1.5% of
// total execution time). The signal handler writes crash info directly
// to cpu_state via the _cpu pointer (x1) from ucontext.
__thread volatile sig_atomic_t in_jit;
__thread volatile addr_t jit_saved_pc;  // block start PC, read by signal handler

// Stage-trace profiling hooks (OpenMinis): no-op stubs so exit paths link.
int stage_trace_on(void) { return 0; }
void dump_stage_trace(void) { }

// PC dispatch trace: capture first N consecutive guest PCs hitting the
// dispatch loop. Used for V8-realistic micro-bench harness. Set
// ISH_PC_TRACE_FILE=/path to enable; trace is filtered to a hot range
// for size, written at exit.
#define PC_TRACE_MAX 4096
static uint64_t g_pc_trace[PC_TRACE_MAX];
static _Atomic int g_pc_trace_n;
static int g_pc_trace_enabled = -1;
static uint64_t g_pc_trace_lo, g_pc_trace_hi;

static inline void pc_trace_record(uint64_t pc) {
    if (g_pc_trace_enabled == -1) {
        const char *path = getenv("ISH_PC_TRACE_FILE");
        g_pc_trace_enabled = path ? 1 : 0;
        const char *r = getenv("ISH_PC_TRACE_RANGE");
        if (r) {
            unsigned long long lo, hi;
            if (sscanf(r, "%llx-%llx", &lo, &hi) == 2) {
                g_pc_trace_lo = lo; g_pc_trace_hi = hi;
            }
        }
        if (g_pc_trace_lo == 0) {
            g_pc_trace_lo = 0xee900000ULL;
            g_pc_trace_hi = 0xee940000ULL;
        }
    }
    if (g_pc_trace_enabled <= 0) return;
    if (pc < g_pc_trace_lo || pc >= g_pc_trace_hi) return;
    int n = atomic_fetch_add_explicit(&g_pc_trace_n, 1, memory_order_relaxed);
    if (n < PC_TRACE_MAX) g_pc_trace[n] = pc;
}

void dump_pc_trace(void) {
    if (g_pc_trace_enabled <= 0) return;
    const char *path = getenv("ISH_PC_TRACE_FILE");
    if (!path) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    int n = atomic_load_explicit(&g_pc_trace_n, memory_order_relaxed);
    if (n > PC_TRACE_MAX) n = PC_TRACE_MAX;
    for (int i = 0; i < n; i++) fprintf(f, "0x%llx\n", (unsigned long long)g_pc_trace[i]);
    fclose(f);
    fprintf(stderr, "[pc_trace] wrote %d PCs to %s\n", n, path);
}

// PC histogram for trace-JIT feasibility study.
// Sampled at every INT_TIMER tick (every 1024 blocks). 1MB buckets covering
// low 4GB. Set ISH_PC_HIST=1 to enable. Dump via dump_pc_hist() at exit.
// ISH_PC_HIST_FINE: 256-byte buckets over a 16MB window based at 0xef900000
// (covers libpython + musl for function-level attribution). Default off keeps the
// original coarse 64KB/4GB histogram.
#define PC_HIST_FINE_BASE  0xeee00000ULL
#define PC_HIST_FINE_SHIFT 8            // 256-byte buckets
#define PC_HIST_FINE_N     (32*1024*1024 / 256)   // 16MB / 256 = 65536 buckets
static _Atomic uint64_t pc_hist_fine[PC_HIST_FINE_N];
static int pc_hist_fine_on = -1;
static inline int pc_fine_on(void) {
    if (pc_hist_fine_on == -1) { extern char *getenv(const char*);
        const char *e = getenv("ISH_PC_HIST_FINE"); pc_hist_fine_on = (e && e[0]=='1') ? 1 : 0; }
    return pc_hist_fine_on;
}
#define PC_HIST_BUCKETS 65536  // 64KB each, low 4GB
#define PC_HIST_SHIFT   16
static _Atomic uint64_t pc_hist[PC_HIST_BUCKETS];
static int pc_hist_enabled = -1;
static inline int pc_hist_on(void) {
    if (pc_hist_enabled == -1) {
        const char *e = getenv("ISH_PC_HIST");
        pc_hist_enabled = (e && e[0] == '1') ? 1 : 0;
    }
    return pc_hist_enabled;
}
void dump_pc_hist(void) {
    if (!pc_hist_on()) return;
    uint64_t total = 0;
    for (int i = 0; i < PC_HIST_BUCKETS; i++) total += pc_hist[i];
    if (total == 0) return;
    /* Per-process file dump: aggregate profiles across fork'd subprocesses (e.g.
     * pip's wheel-build children). Set ISH_PC_HIST_DIR=/dir; each exiting guest
     * process writes raw "bucket count" pairs to <dir>/hist.<pid>.<nonce>. */
    const char *dir = getenv("ISH_PC_HIST_DIR");
    if (dir) {
        char path[512];
        extern int current_pid(void);
        snprintf(path, sizeof(path), "%s/hist.%d.%llu", dir, current_pid(),
                 (unsigned long long)total);
        FILE *pf = fopen(path, "w");
        if (pf) {
            if (pc_fine_on()) {   /* 256-byte buckets: emit absolute addr + count */
                for (int i = 0; i < PC_HIST_FINE_N; i++)
                    if (pc_hist_fine[i])
                        fprintf(pf, "%llx %llu\n",
                                (unsigned long long)(PC_HIST_FINE_BASE + ((uint64_t)i << PC_HIST_FINE_SHIFT)),
                                (unsigned long long)pc_hist_fine[i]);
            } else {
                for (int i = 0; i < PC_HIST_BUCKETS; i++)
                    if (pc_hist[i]) fprintf(pf, "%d %llu\n", i, (unsigned long long)pc_hist[i]);
            }
            fclose(pf);
        }
    }
    fprintf(stderr, "=== PC histogram (insn-weighted, dispatched blocks, total=%llu) ===\n",
            (unsigned long long)total);
    for (int i = 0; i < PC_HIST_BUCKETS; i++) {
        uint64_t c = pc_hist[i];
        if (c == 0) continue;
        double pct = 100.0 * (double)c / (double)total;
        if (pct < 0.1) continue;
        fprintf(stderr, "  0x%08x-0x%08x  %8llu  %6.2f%%\n",
                i << PC_HIST_SHIFT, ((i + 1) << PC_HIST_SHIFT) - 1,
                (unsigned long long)c, pct);
    }
    fflush(stderr);
}
// Marker set to 1 on iSH execution threads so the signal handler can distinguish
// iSH threads from app threads (Swift async, networking, UI).
__thread int ish_thread_marker;

// Architecture-specific instruction pointer access
#if defined(GUEST_ARM64)
#define CPU_IP(cpu) ((cpu)->pc)
#define CPU_HAS_SINGLE_STEP 0
#else
#define CPU_IP(cpu) ((cpu)->eip)
#define CPU_HAS_SINGLE_STEP ((cpu)->tf)
#endif

extern int current_pid(void);

#ifdef GUEST_ARM64
__attribute__((weak)) void *mem_ptr(struct mem *mem, addr_t addr, int type) {
    (void) mem;
    (void) addr;
    (void) type;
    return NULL;
}
#endif

#ifdef GUEST_ARM64
bool arm64_block_stats_enabled;
static bool arm64_block_stats_dumped;
static bool arm64_eager_prechain_enabled;
static bool arm64_eager_prechain_incoming_enabled;
static _Atomic uint64_t arm64_block_stats_entries;
static _Atomic uint64_t arm64_block_stats_cache_hits;
static _Atomic uint64_t arm64_block_stats_cache_misses;
static _Atomic uint64_t arm64_block_stats_compiled;
static _Atomic uint64_t arm64_block_stats_code_words;
static _Atomic uint64_t arm64_block_stats_guest_bytes;
static _Atomic uint64_t arm64_block_stats_jump0;
static _Atomic uint64_t arm64_block_stats_jump1;
static _Atomic uint64_t arm64_block_stats_chain_attempts;
static _Atomic uint64_t arm64_block_stats_chain_patches;
static _Atomic uint64_t arm64_block_stats_chain_patch_slot0;
static _Atomic uint64_t arm64_block_stats_chain_patch_slot1;
static _Atomic uint64_t arm64_block_stats_chain_patch_same_page;
static _Atomic uint64_t arm64_block_stats_chain_patch_cross_page;
static _Atomic uint64_t arm64_block_stats_chain_entries;
static _Atomic uint64_t arm64_block_stats_chain_entry_slot0;
static _Atomic uint64_t arm64_block_stats_chain_entry_slot1;
static _Atomic uint64_t arm64_block_stats_chain_entry_unknown_slot;
static _Atomic uint64_t arm64_block_stats_chain_entry_same_page;
static _Atomic uint64_t arm64_block_stats_chain_entry_cross_page;
static _Atomic uint64_t arm64_block_stats_prechain_attempts;
static _Atomic uint64_t arm64_block_stats_prechain_patches;
static _Atomic uint64_t arm64_block_stats_prechain_outgoing_attempts;
static _Atomic uint64_t arm64_block_stats_prechain_outgoing_patches;
static _Atomic uint64_t arm64_block_stats_prechain_incoming_attempts;
static _Atomic uint64_t arm64_block_stats_prechain_incoming_patches;

static bool env_enabled(const char *env) {
    return env != NULL && env[0] != '\0' && strcmp(env, "0") != 0;
}

static bool env_enabled_default(const char *env, bool default_enabled) {
    if (env == NULL)
        return default_enabled;
    return env[0] != '\0' && strcmp(env, "0") != 0;
}
void arm64_block_stats_set_enabled_from_env(const char *env) {
    arm64_block_stats_enabled = env_enabled(env);
}

void arm64_eager_prechain_set_enabled_from_env(const char *env) {
    arm64_eager_prechain_enabled = env_enabled_default(env, true);
}

void arm64_eager_prechain_incoming_set_enabled_from_env(const char *env) {
    // Incoming prechain is default-on again after hardening: only still-fake
    // slots are patched, and older-block incoming patching is skipped while
    // multiple guest threads are active. Keep ISH_ARM64_EAGER_PRECHAIN_INCOMING=0
    // as an explicit diagnostic/safety opt-out.
    arm64_eager_prechain_incoming_enabled = env_enabled_default(env, true);
}

void arm64_block_stats_dump_if_enabled(void) {
    if (!arm64_block_stats_enabled || arm64_block_stats_dumped)
        return;
    arm64_block_stats_dumped = true;
    fprintf(stderr,
            "ARM64_BLOCK_STATS entries=%llu cache_hits=%llu cache_misses=%llu compiled=%llu code_words=%llu guest_bytes=%llu jump0=%llu jump1=%llu chain_attempts=%llu chain_patches=%llu chain_patch_slot0=%llu chain_patch_slot1=%llu chain_patch_same_page=%llu chain_patch_cross_page=%llu chain_entries=%llu chain_entry_slot0=%llu chain_entry_slot1=%llu chain_entry_unknown_slot=%llu chain_entry_same_page=%llu chain_entry_cross_page=%llu prechain_attempts=%llu prechain_patches=%llu prechain_outgoing_attempts=%llu prechain_outgoing_patches=%llu prechain_incoming_attempts=%llu prechain_incoming_patches=%llu\n",
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_entries, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_cache_hits, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_cache_misses, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_compiled, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_code_words, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_guest_bytes, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_jump0, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_jump1, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_attempts, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_patches, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_patch_slot0, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_patch_slot1, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_patch_same_page, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_patch_cross_page, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_entries, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_entry_slot0, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_entry_slot1, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_entry_unknown_slot, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_entry_same_page, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_chain_entry_cross_page, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_prechain_attempts, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_prechain_patches, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_prechain_outgoing_attempts, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_prechain_outgoing_patches, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_prechain_incoming_attempts, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&arm64_block_stats_prechain_incoming_patches, memory_order_relaxed));
    fflush(stderr);
}

#define ARM64_BLOCK_STAT_INC(counter) do { \
    if (arm64_block_stats_enabled) \
        atomic_fetch_add_explicit(&(counter), 1, memory_order_relaxed); \
} while (0)
#define ARM64_BLOCK_STAT_ADD(counter, value) do { \
    if (arm64_block_stats_enabled) \
        atomic_fetch_add_explicit(&(counter), (uint64_t)(value), memory_order_relaxed); \
} while (0)

void arm64_block_stats_count_chained_entry(struct fiber_block *from, unsigned long to_code) {
    if (!arm64_block_stats_enabled || from == NULL)
        return;

    struct fiber_block *to = (struct fiber_block *)((char *)to_code - offsetof(struct fiber_block, code));
    atomic_fetch_add_explicit(&arm64_block_stats_chain_entries, 1, memory_order_relaxed);
    if (PAGE(from->addr) == PAGE(to->addr))
        atomic_fetch_add_explicit(&arm64_block_stats_chain_entry_same_page, 1, memory_order_relaxed);
    else
        atomic_fetch_add_explicit(&arm64_block_stats_chain_entry_cross_page, 1, memory_order_relaxed);

    bool matched_slot = false;
    for (int i = 0; i <= 1; i++) {
        if (from->jump_ip[i] != NULL && *from->jump_ip[i] == to_code) {
            if (i == 0)
                atomic_fetch_add_explicit(&arm64_block_stats_chain_entry_slot0, 1, memory_order_relaxed);
            else
                atomic_fetch_add_explicit(&arm64_block_stats_chain_entry_slot1, 1, memory_order_relaxed);
            matched_slot = true;
        }
    }
    if (!matched_slot)
        atomic_fetch_add_explicit(&arm64_block_stats_chain_entry_unknown_slot, 1, memory_order_relaxed);
}
#else
#define ARM64_BLOCK_STAT_INC(counter) do {} while (0)
#define ARM64_BLOCK_STAT_ADD(counter, value) do {} while (0)
#endif

#ifdef GUEST_ARM64
// Optional dispatch profile. Exact counts require ISH_JIT=0 and a gadget
// build with DISABLE_BLOCK_CHAINING + DISABLE_RET_CACHE (ordinary builds
// bypass dispatch on chained edges). Never pretend unsupported env switches
// such as ISH_NO_CHAIN make this checkout's gadget engine exact.
#define BLK_PROF_SZ (1u << 18)
#define BLK_PROF_MOD (1ull << 63)
static struct { uint64_t key, insns, count; } *blk_prof;
static pthread_once_t blk_prof_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t blk_prof_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t blk_prof_dropped;
static const char *blk_prof_file;
// Private path registry: never touch data->jit_mod or initialize the JIT.
#define BLK_PROF_MAX_MODS 1024
static char *blk_prof_paths[BLK_PROF_MAX_MODS];
static unsigned blk_prof_npaths;
static __thread bool blk_prof_ready;
// Cache only within a guest quantum (mem read-locked), not across mm teardown.
static __thread struct {
    bool valid;
    struct mmu *mmu;
    uint64_t changes, page, off;
    int mod;
} blk_prof_mapping;
static void blk_prof_init(void);
void dump_block_prof(void) {
    pthread_once(&blk_prof_once, blk_prof_init);
    if (!blk_prof) return;
    pthread_mutex_lock(&blk_prof_lock);
    FILE *f = fopen(blk_prof_file, "w");
    if (!f) { perror("block profile"); pthread_mutex_unlock(&blk_prof_lock); return; }
    fprintf(f, "# dispatch profile; dropped=%llu; exact requires gadget no-chain/no-ret-cache build\n",
            (unsigned long long) blk_prof_dropped);
    for (unsigned i = 0; i < BLK_PROF_SZ; i++) {
        uint64_t k = blk_prof[i].key;
        if (!k) continue;
        if (k & BLK_PROF_MOD) {
            unsigned mod = (unsigned) ((k >> 40) & ((1u << 22) - 1));
            fprintf(f, "%s %llx %llu %llu\n", blk_prof_paths[mod],
                    (unsigned long long) (k & ((1ull << 40) - 1)),
                    (unsigned long long) blk_prof[i].insns, (unsigned long long) blk_prof[i].count);
            continue;
        }
        fprintf(f, "%llx %llu %llu\n", (unsigned long long) k,
                (unsigned long long) blk_prof[i].insns, (unsigned long long) blk_prof[i].count);
    }
    fclose(f);
    pthread_mutex_unlock(&blk_prof_lock);
}
static void blk_prof_init(void) {
    blk_prof_file = getenv("ISH_BLOCK_PROF_FILE");
    if (!blk_prof_file || !*blk_prof_file) return;
    blk_prof = calloc(BLK_PROF_SZ, sizeof(*blk_prof));
    if (!blk_prof) return;
    atexit(dump_block_prof);
    fprintf(stderr, "[block_prof] dispatch sampling enabled; exact counts need ISH_JIT=0, "
            "DISABLE_BLOCK_CHAINING and DISABLE_RET_CACHE; "
            "ISH_NO_CHAIN/ISH_NO_RETCACHE are unsupported\n");
}
// Caller holds blk_prof_lock and the guest address space read lock. Match
// cm_locate's file-offset convention, including host-page rounding in realfs.
// Anonymous/unresolved mappings stay raw addresses, never invented offsets.
static int blk_prof_locate(struct tlb *tlb, addr_t pc, uint64_t *off) {
    if (!tlb || !tlb->mmu) return -1;
    uint64_t changes = __atomic_load_n(&tlb->mmu->changes, __ATOMIC_ACQUIRE);
    if (blk_prof_mapping.valid && blk_prof_mapping.mmu == tlb->mmu &&
            blk_prof_mapping.changes == changes && blk_prof_mapping.page == PAGE(pc)) {
        *off = blk_prof_mapping.off + PGOFFSET(pc);
        return blk_prof_mapping.mod;
    }
    struct mem *mem = container_of(tlb->mmu, struct mem, mmu);
    struct pt_entry *pt = mem_pt(mem, PAGE(pc));
    int mod = -1;
    uint64_t base_off = 0;
    if (pt && pt->data && pt->data->fd) {
        struct data *data = pt->data;
        char path[MAX_PATH];
        if (data->name) {
            snprintf(path, sizeof(path), "%s", data->name);
        } else if (generic_getpath(data->fd, path) < 0) {
            path[0] = '\0';
        }
        if (path[0]) {
            for (unsigned i = 0; i < blk_prof_npaths; i++) {
                if (!strcmp(blk_prof_paths[i], path)) { mod = (int) i; break; }
            }
            if (mod < 0 && blk_prof_npaths < BLK_PROF_MAX_MODS) {
                char *copy = strdup(path);
                if (copy) {
                    mod = (int) blk_prof_npaths;
                    blk_prof_paths[blk_prof_npaths++] = copy;
                }
            }
        }
        base_off = data->file_offset - data->file_offset % real_page_size + pt->offset;
    }
    blk_prof_mapping.valid = true;
    blk_prof_mapping.mmu = tlb->mmu;
    blk_prof_mapping.changes = changes;
    blk_prof_mapping.page = PAGE(pc);
    blk_prof_mapping.off = base_off;
    blk_prof_mapping.mod = mod;
    *off = base_off + PGOFFSET(pc);
    return mod;
}
static void blk_prof_record(struct tlb *tlb, struct fiber_block *block) {
    // Initialized once per execution thread before dispatch; disabled mode
    // does not call pthread_once, resolve mappings, or acquire any mutex here.
    if (!blk_prof) return;
    uint64_t key = block->addr;
    if (!key) return;
    pthread_mutex_lock(&blk_prof_lock);
    uint64_t off;
    int mod = blk_prof_locate(tlb, block->addr, &off);
    if (mod >= 0 && off < (1ull << 40))
        key = BLK_PROF_MOD | (uint64_t) mod << 40 | off;
    // gen.c stores the last byte, not the exclusive instruction end.
    uint64_t insns = ((block->end_addr - block->addr) >> 2) + 1;
    unsigned h = (unsigned) ((key * 0x9e3779b97f4a7c15ull) >> 46);
    for (unsigned probe = 0; probe < 64; probe++) {
        unsigned i = (h + probe) & (BLK_PROF_SZ - 1);
        if (!blk_prof[i].key || (blk_prof[i].key == key && blk_prof[i].insns == insns)) {
            blk_prof[i].key = key;
            blk_prof[i].insns = insns;
            blk_prof[i].count++;
            pthread_mutex_unlock(&blk_prof_lock);
            return;
        }
    }
    blk_prof_dropped++;
    pthread_mutex_unlock(&blk_prof_lock);
}
#endif

// Stubs / debug hooks referenced from assembly/gen.c/tlb.c
// High-bit tracing is an opt-in diagnostic. It is useful when chasing W/X
// register-extension bugs, but it is not a valid invariant for normal AArch64
// execution: the dynamic linker and language runtimes legitimately keep tagged
// and maskable 64-bit values in general-purpose registers.
volatile bool g_trace_highbits = false;
volatile addr_t g_watch_page_val = 0;
// Second watched page, contiguous with a shadow copy of the first so the asm
// fast path can ldp both. main.c keeps g_watch_pages[0] == g_watch_page_val.
volatile addr_t g_watch_pages[2] = {0, 0};

#ifdef ISH_GADGET_PROFILE
// Gadget call profile: ring buffer of next-gadget pointers, written by `gret`.
// 64K entries; reader (atexit handler) processes after run.
__attribute__((aligned(64))) uint64_t g_profile_buf[65536] = {0};
__attribute__((aligned(64))) uint64_t g_profile_idx = 0;
#endif

#define TRACE_PC_MAX 16
volatile bool g_trace_guest_pc = false;
static addr_t g_trace_pc_vals[TRACE_PC_MAX];
static addr_t g_trace_pc_masks[TRACE_PC_MAX];
static int g_trace_pc_count = 0;

static bool g_trace_gate_enabled = false;
static addr_t g_trace_gate_pc = 0;
static addr_t g_trace_gate_mask = ~(addr_t) 0;
static bool g_trace_gate_x4_enabled = false;
static uint64_t g_trace_gate_x4 = 0;
static int g_trace_gate_budget = 0; // 0 = unlimited after first gate hit

static __thread bool t_trace_gate_open = false;
static __thread int t_trace_gate_left = 0;

bool asbestos_should_trace_guest_pc(addr_t pc) {
    if (!g_trace_guest_pc)
        return false;
    for (int i = 0; i < g_trace_pc_count; i++) {
        if ((pc & g_trace_pc_masks[i]) == (g_trace_pc_vals[i] & g_trace_pc_masks[i]))
            return true;
    }
    return false;
}

void asbestos_set_trace_pcs(const char *spec) {
    g_trace_guest_pc = false;
    g_trace_pc_count = 0;
    if (spec == NULL || spec[0] == '\0')
        return;

    char *copy = strdup(spec);
    if (copy == NULL)
        return;

    for (char *tok = strtok(copy, ", "); tok != NULL; tok = strtok(NULL, ", ")) {
        if (*tok == '\0' || g_trace_pc_count >= TRACE_PC_MAX)
            continue;

        char *slash = strchr(tok, '/');
        addr_t value = 0;
        addr_t mask = ~(addr_t) 0;

        if (slash != NULL) {
            *slash = '\0';
            value = (addr_t) strtoull(tok, NULL, 0);
            mask = (addr_t) strtoull(slash + 1, NULL, 0);
        } else {
            value = (addr_t) strtoull(tok, NULL, 0);
            // Convenience: small values are treated as guest-offset matchers
            // (e.g., 0x170aec matches pc&0xffffff).
            if (value <= 0xffffff)
                mask = 0xffffff;
        }

        g_trace_pc_vals[g_trace_pc_count] = value;
        g_trace_pc_masks[g_trace_pc_count] = mask;
        g_trace_pc_count++;
    }

    free(copy);
    g_trace_guest_pc = g_trace_pc_count > 0;
    if (g_trace_guest_pc) {
        fprintf(stderr, "TRACEPC enabled (%d matchers) via ISH_TRACE_PCS\n", g_trace_pc_count);
    }
}

void asbestos_set_trace_gate(const char *pc_spec, const char *x4_spec, const char *budget_spec) {
    g_trace_gate_enabled = false;
    g_trace_gate_pc = 0;
    g_trace_gate_mask = ~(addr_t) 0;
    g_trace_gate_x4_enabled = false;
    g_trace_gate_x4 = 0;
    g_trace_gate_budget = 0;
    t_trace_gate_open = false;
    t_trace_gate_left = 0;

    if (pc_spec == NULL || pc_spec[0] == '\0')
        return;

    char *copy = strdup(pc_spec);
    if (copy == NULL)
        return;

    char *slash = strchr(copy, '/');
    if (slash != NULL) {
        *slash = '\0';
        g_trace_gate_pc = (addr_t) strtoull(copy, NULL, 0);
        g_trace_gate_mask = (addr_t) strtoull(slash + 1, NULL, 0);
    } else {
        g_trace_gate_pc = (addr_t) strtoull(copy, NULL, 0);
        if (g_trace_gate_pc <= 0xffffff)
            g_trace_gate_mask = 0xffffff;
    }
    free(copy);

    if (x4_spec != NULL && x4_spec[0] != '\0') {
        g_trace_gate_x4 = strtoull(x4_spec, NULL, 0);
        g_trace_gate_x4_enabled = true;
    }

    if (budget_spec != NULL && budget_spec[0] != '\0') {
        long budget = strtol(budget_spec, NULL, 0);
        if (budget > 0)
            g_trace_gate_budget = (int) budget;
    }

    g_trace_gate_enabled = true;
    fprintf(stderr, "TRACEGATE enabled pc=%#llx/%#llx",
            (unsigned long long) g_trace_gate_pc,
            (unsigned long long) g_trace_gate_mask);
    if (g_trace_gate_x4_enabled)
        fprintf(stderr, " x4=%#llx", (unsigned long long) g_trace_gate_x4);
    if (g_trace_gate_budget > 0)
        fprintf(stderr, " budget=%d", g_trace_gate_budget);
    fputc('\n', stderr);
}

static bool trace_gate_allow(struct cpu_state *cpu) {
    if (!g_trace_gate_enabled)
        return true;

    if (t_trace_gate_open && g_trace_gate_budget > 0 && t_trace_gate_left == 0)
        t_trace_gate_open = false;

    if (!t_trace_gate_open) {
        if ((cpu->pc & g_trace_gate_mask) != (g_trace_gate_pc & g_trace_gate_mask))
            return false;
        if (g_trace_gate_x4_enabled && cpu->x4 != g_trace_gate_x4)
            return false;

        t_trace_gate_open = true;
        t_trace_gate_left = g_trace_gate_budget;
        fprintf(stderr, "TRACEGATE open pc=%#llx x4=%#llx\n",
                (unsigned long long) cpu->pc,
                (unsigned long long) cpu->x4);
    }

    if (g_trace_gate_budget > 0 && t_trace_gate_left > 0)
        t_trace_gate_left--;

    return true;
}

static bool trace_read_u64(struct cpu_state *cpu, addr_t addr, uint64_t *out) {
    struct mem *mem = container_of(cpu->mmu, struct mem, mmu);
    void *ptr = mem_ptr(mem, addr, MEM_READ);
    if (ptr == NULL)
        return false;
    memcpy(out, ptr, sizeof(*out));
    return true;
}

static bool trace_read_u32(struct cpu_state *cpu, addr_t addr, uint32_t *out) {
    struct mem *mem = container_of(cpu->mmu, struct mem, mmu);
    void *ptr = mem_ptr(mem, addr, MEM_READ);
    if (ptr == NULL)
        return false;
    memcpy(out, ptr, sizeof(*out));
    return true;
}

static void trace_dump_obj(struct cpu_state *cpu, const char *name, addr_t addr) {
    uint64_t q0 = 0, q1 = 0, q2 = 0, q3 = 0;
    bool ok0 = trace_read_u64(cpu, addr + 0, &q0);
    bool ok1 = trace_read_u64(cpu, addr + 8, &q1);
    bool ok2 = trace_read_u64(cpu, addr + 16, &q2);
    bool ok3 = trace_read_u64(cpu, addr + 24, &q3);
    fprintf(stderr, "TRACEOBJ %s=%#llx +0=%s%#llx +8=%s%#llx +16=%s%#llx +24=%s%#llx\n",
            name,
            (unsigned long long) addr,
            ok0 ? "" : "!", (unsigned long long) q0,
            ok1 ? "" : "!", (unsigned long long) q1,
            ok2 ? "" : "!", (unsigned long long) q2,
            ok3 ? "" : "!", (unsigned long long) q3);
}

void jit_trace_regs(struct cpu_state *cpu) {
    if (!trace_gate_allow(cpu))
        return;

    fprintf(stderr,
            "TRACEPC pc=%#llx x0=%#llx x1=%#llx x2=%#llx x3=%#llx x4=%#llx x5=%#llx x19=%#llx x20=%#llx x21=%#llx x22=%#llx x23=%#llx x24=%#llx x25=%#llx x26=%#llx x27=%#llx x30=%#llx\n",
            (unsigned long long) cpu->pc,
            (unsigned long long) cpu->x0,
            (unsigned long long) cpu->x1,
            (unsigned long long) cpu->x2,
            (unsigned long long) cpu->x3,
            (unsigned long long) cpu->x4,
            (unsigned long long) cpu->x5,
            (unsigned long long) cpu->x19,
            (unsigned long long) cpu->x20,
            (unsigned long long) cpu->x21,
            (unsigned long long) cpu->x22,
            (unsigned long long) cpu->x23,
            (unsigned long long) cpu->x24,
            (unsigned long long) cpu->x25,
            (unsigned long long) cpu->x26,
            (unsigned long long) cpu->x27,
            (unsigned long long) cpu->x30);

    // HotSpot replay triage around libjvm+0x170aec path: dump key objects.
    addr_t off = cpu->pc & 0xffffff;
    if (off == 0x170aec || off == 0x170b50 || off == 0x170b58 ||
            off == 0x170b64 || off == 0x170b70 || off == 0x170b74 ||
            off == 0xe5aaec || off == 0xe5ab50 || off == 0xe5ab58 ||
            off == 0xe5ab64 || off == 0xe5ab70 || off == 0xe5ab74) {
        trace_dump_obj(cpu, "x19", cpu->x19);
        trace_dump_obj(cpu, "x20", cpu->x20);
        trace_dump_obj(cpu, "x1", cpu->x1);
        trace_dump_obj(cpu, "x0", cpu->x0);
    }

    // Replay triage around the libjvm+0x80334c crash sequence (absolute low24
    // around 0x4ed2xx/0x4ed3xx for this mmap layout): inspect the x26 object
    // and the just-loaded x0 pointer chain.
    if (off == 0x24f580 || off == 0x250400 || off == 0x250464 ||
            off == 0x2504b0 || off == 0x2504fc || off == 0x250550 ||
            off == 0x250564 || off == 0x25057c || off == 0x4ebad4 ||
            off == 0x4ed15c || off == 0x4ed220 || off == 0x4ed230 ||
            off == 0x4ed250 || off == 0x4ed344 || off == 0x4ed348) {
        trace_dump_obj(cpu, "x24", cpu->x24);
        trace_dump_obj(cpu, "x26", cpu->x26);
        trace_dump_obj(cpu, "x0", cpu->x0);
        if (off == 0x250400 || off == 0x250464 || off == 0x2504b0 ||
                off == 0x2504fc || off == 0x250550 || off == 0x250564 ||
                off == 0x25057c) {
            uint32_t idx1 = 0, idx19 = 0, idx20 = 0, idx22 = 0;
            bool ok_idx1 = trace_read_u32(cpu, cpu->x1 + 40, &idx1);
            bool ok_idx19 = trace_read_u32(cpu, cpu->x19 + 40, &idx19);
            bool ok_idx20 = trace_read_u32(cpu, cpu->x20 + 40, &idx20);
            bool ok_idx22 = trace_read_u32(cpu, cpu->x22 + 40, &idx22);
            fprintf(stderr,
                    "TRACE566400 pc=%#llx x0=%#llx x1=%#llx(+40=%s%u) x19=%#llx(+40=%s%u) x20=%#llx(+40=%s%u) x22=%#llx(+40=%s%u) x2=%#llx x3=%#llx x4=%#llx\n",
                    (unsigned long long) cpu->pc,
                    (unsigned long long) cpu->x0,
                    (unsigned long long) cpu->x1, ok_idx1 ? "" : "!", ok_idx1 ? idx1 : 0,
                    (unsigned long long) cpu->x19, ok_idx19 ? "" : "!", ok_idx19 ? idx19 : 0,
                    (unsigned long long) cpu->x20, ok_idx20 ? "" : "!", ok_idx20 ? idx20 : 0,
                    (unsigned long long) cpu->x22, ok_idx22 ? "" : "!", ok_idx22 ? idx22 : 0,
                    (unsigned long long) cpu->x2,
                    (unsigned long long) cpu->x3,
                    (unsigned long long) cpu->x4);
            trace_dump_obj(cpu, "f566400_x1", cpu->x1);
            trace_dump_obj(cpu, "f566400_x19", cpu->x19);
            trace_dump_obj(cpu, "f566400_x20", cpu->x20);
            trace_dump_obj(cpu, "f566400_x22", cpu->x22);
        }

        if (off == 0x24f580) {
            uint32_t idx1 = 0, idx3 = 0;
            bool ok_idx1 = trace_read_u32(cpu, cpu->x1 + 40, &idx1);
            bool ok_idx3 = trace_read_u32(cpu, cpu->x3 + 40, &idx3);
            fprintf(stderr,
                    "TRACE565580 x1=%#llx +40=%s%u x3=%#llx +40=%s%u x4=%#llx\n",
                    (unsigned long long) cpu->x1,
                    ok_idx1 ? "" : "!", ok_idx1 ? idx1 : 0,
                    (unsigned long long) cpu->x3,
                    ok_idx3 ? "" : "!", ok_idx3 ? idx3 : 0,
                    (unsigned long long) cpu->x4);
            trace_dump_obj(cpu, "f565580_x1", cpu->x1);
            trace_dump_obj(cpu, "f565580_x3", cpu->x3);
        }

        if (off == 0x4ebad4) {
            uint32_t in_idx40 = 0;
            bool ok_in_idx40 = trace_read_u32(cpu, cpu->x1 + 40, &in_idx40);
            fprintf(stderr, "TRACECALL x1=%#llx +40=%s%u\n",
                    (unsigned long long) cpu->x1,
                    ok_in_idx40 ? "" : "!",
                    ok_in_idx40 ? in_idx40 : 0);
            trace_dump_obj(cpu, "call_x1", cpu->x1);
        }

        if (off == 0x4ed15c) {
            uint32_t idx40 = 0;
            bool ok_idx40 = trace_read_u32(cpu, cpu->x0 + 40, &idx40);
            fprintf(stderr, "TRACERET x0=%#llx +40=%s%u\n",
                    (unsigned long long) cpu->x0,
                    ok_idx40 ? "" : "!",
                    ok_idx40 ? idx40 : 0);
        }

        if (off == 0x4ed220) {
            uint64_t t0 = 0, t1 = 0, t2 = 0;
            bool ok0 = trace_read_u64(cpu, cpu->x0 + 0, &t0);
            bool ok1 = trace_read_u64(cpu, cpu->x0 + 8, &t1);
            bool ok2 = trace_read_u64(cpu, cpu->x0 + 16, &t2);
            fprintf(stderr,
                    "TRACEARR x0=%#llx [0]=%s%#llx [1]=%s%#llx [2]=%s%#llx\n",
                    (unsigned long long) cpu->x0,
                    ok0 ? "" : "!", (unsigned long long) t0,
                    ok1 ? "" : "!", (unsigned long long) t1,
                    ok2 ? "" : "!", (unsigned long long) t2);
            if (ok0 && t0 != 0)
                trace_dump_obj(cpu, "arr0", (addr_t) t0);
            if (ok1 && t1 != 0)
                trace_dump_obj(cpu, "arr1", (addr_t) t1);
            if (ok2 && t2 != 0)
                trace_dump_obj(cpu, "arr2", (addr_t) t2);
        }
    }

    // Hash-slot replay triage around libjvm+0x34710c..+0x3471ec.
    if (off == 0x3110c || off == 0x311e4 || off == 0x311e8 || off == 0x311ec) {
        uint64_t slot_key = 0, table_ptr = 0;
        uint32_t slot_index = 0;
        bool ok_key = trace_read_u64(cpu, cpu->x5 + 928, &slot_key);
        bool ok_idx = trace_read_u32(cpu, cpu->x5 + 936, &slot_index);
        bool ok_tab = trace_read_u64(cpu, cpu->x0 + 912, &table_ptr);
        fprintf(stderr,
                "TRACESLOT pc=%#llx x0=%#llx x1=%#llx x5=%#llx slot_key=%s%#llx slot_idx=%s%u table=%s%#llx\n",
                (unsigned long long) cpu->pc,
                (unsigned long long) cpu->x0,
                (unsigned long long) cpu->x1,
                (unsigned long long) cpu->x5,
                ok_key ? "" : "!", (unsigned long long) slot_key,
                ok_idx ? "" : "!", ok_idx ? slot_index : 0,
                ok_tab ? "" : "!", (unsigned long long) table_ptr);
        if (ok_tab && table_ptr != 0) {
            uint64_t e0 = 0, e1 = 0, e2 = 0;
            bool ok_e0 = trace_read_u64(cpu, table_ptr + 0, &e0);
            bool ok_e1 = trace_read_u64(cpu, table_ptr + 8, &e1);
            bool ok_e2 = trace_read_u64(cpu, table_ptr + 16, &e2);
            fprintf(stderr,
                    "TRACESLOT entries base=%#llx [0]=%s%#llx [1]=%s%#llx [2]=%s%#llx\n",
                    (unsigned long long) table_ptr,
                    ok_e0 ? "" : "!", (unsigned long long) e0,
                    ok_e1 ? "" : "!", (unsigned long long) e1,
                    ok_e2 ? "" : "!", (unsigned long long) e2);
            if (ok_e0 && e0 != 0)
                trace_dump_obj(cpu, "slot_e0", (addr_t) e0);
            if (ok_e1 && e1 != 0)
                trace_dump_obj(cpu, "slot_e1", (addr_t) e1);
            if (ok_e2 && e2 != 0)
                trace_dump_obj(cpu, "slot_e2", (addr_t) e2);
        }
    }
}
// Write-watchpoint recording (diagnostic). Arm with ISH_WATCH_PAGE=<hex page>;
// every guest store to that page (asm fast path via jit_watch_write_hit, C
// helpers via c_watch_write_hit) is recorded in a ring, dumped on fatal GPF
// (ISH_GPF_BT) and at exit. block_pc is the start PC of the translated block
// doing the store — symbolizable against the guest binary.
#define WATCH_RING 8192
// stored_lo/hi = a candidate stored value captured from cpu regs at the hit
// (for the numCalleeLocals block we snapshot x9, the value being str'd).
static struct watch_hit { uint64_t addr, block_pc, cpu_pc, stored; uint32_t field_val; int c_path; } watch_ring[WATCH_RING];
static _Atomic uint32_t watch_ring_n;
// Optional sub-page record filter (ISH_WATCH_LO/ISH_WATCH_HI, hex): keeps the
// ring from being flooded by unrelated writes to the same hot heap page.
// ISH_WATCH_FIELD: a u32 guest address snapshotted at every hit (pre-store),
// so the timeline shows exactly when the field changed and which recorded
// write (or unrecorded host-side write) it correlates with.
volatile uint64_t g_watch_lo, g_watch_hi, g_watch_lo2, g_watch_hi2, g_watch_field;
uint32_t mem_watch_peek32(uint64_t addr);  // kernel/memory.c
static inline void watch_record2(uint64_t addr, uint64_t block_pc, uint64_t cpu_pc, uint64_t stored, int c_path) {
    if (c_path < 2 && g_watch_hi &&
            (addr < g_watch_lo || addr >= g_watch_hi) &&
            !(g_watch_hi2 && addr >= g_watch_lo2 && addr < g_watch_hi2))
        return;
    uint32_t fv = g_watch_field ? mem_watch_peek32(g_watch_field) : 0;
    uint32_t i = atomic_fetch_add_explicit(&watch_ring_n, 1, memory_order_relaxed);
    watch_ring[i % WATCH_RING] = (struct watch_hit){addr, block_pc, cpu_pc, stored, fv, c_path};
}
static inline void watch_record(uint64_t addr, uint64_t block_pc, uint64_t cpu_pc, int c_path) {
    watch_record2(addr, block_pc, cpu_pc, 0, c_path);
}
void c_watch_write_hit(addr_t addr, const char *caller) {
    (void)caller;
    watch_record(addr, jit_saved_pc, 0, 1);
}
// Register snapshot at the moment the watched FIELD itself is stored: the
// store gadget reads its value from cpu->regs, so regs[] shows both the value
// about to be written and the source pointers the guest derived it from.
uint64_t g_watch_field_regs[32];
volatile int g_watch_field_hit_count;
// Snapshot the LAST store to the watched field (not just the first): the store
// that leaves the value wrong is what we want, and it's usually the last one.
uint64_t g_watch_field_last_regs[32];
void jit_watch_write_hit(struct cpu_state *cpu, addr_t store_addr, unsigned long *code_ptr) {
    (void)code_ptr;
    if (cpu && g_watch_field && store_addr == g_watch_field) {
        if (g_watch_field_hit_count++ == 0)
            for (int i = 0; i < 31; i++) g_watch_field_regs[i] = cpu->regs[i];
        for (int i = 0; i < 31; i++) g_watch_field_last_regs[i] = cpu->regs[i];
        g_watch_field_regs[31] = g_watch_field_last_regs[31] = cpu->pc;
    }
    // For the numCalleeLocals block (0x41eee2c), x9 is the value being stored
    // to [x0+0x10]. Capture it so the ring shows what actually got written.
    uint64_t stored = cpu ? cpu->regs[9] : 0;
    watch_record2(store_addr, jit_saved_pc, cpu ? cpu->pc : 0, stored, 0);
}
// Host-side write acquisition on the watched page (mem_ptr MEM_WRITE: syscall
// user_write, madvise zeroing, CoW copies...) — bypasses the guest store
// gadgets, so record it separately; not subject to the LO/HI window.
void watch_record_memptr(uint64_t addr) {
    watch_record(addr, jit_saved_pc, 0, 2);
}
void dump_watch_hits(uint64_t filter_lo, uint64_t filter_hi) {
    uint32_t total = atomic_load_explicit(&watch_ring_n, memory_order_relaxed);
    uint32_t kept = total < WATCH_RING ? total : WATCH_RING;
    fprintf(stderr, "[watch] %u total hits, showing last %u in [0x%llx,0x%llx)\n",
            total, kept, (unsigned long long)filter_lo, (unsigned long long)filter_hi);
    for (uint32_t k = 0; k < kept; k++) {
        uint32_t i = (total - kept + k) % WATCH_RING;
        struct watch_hit *h = &watch_ring[i];
        if (filter_hi && (h->addr < filter_lo || h->addr >= filter_hi))
            continue;
        fprintf(stderr, "[watch] #%u addr=0x%llx block_pc=0x%llx cpu_pc=0x%llx field=0x%x %s\n",
                total - kept + k, (unsigned long long)h->addr,
                (unsigned long long)h->block_pc, (unsigned long long)h->cpu_pc,
                h->field_val,
                h->c_path == 2 ? "(mem_ptr)" : h->c_path ? "(C)" : "(jit)");
    }
}
// Scan the whole ring for any store overlapping [addr, addr+8) — used at GPF to
// answer "was the crashing object's numCalleeLocals qword ever written?"
void dump_watch_hits_for(uint64_t addr) {
    uint32_t total = atomic_load_explicit(&watch_ring_n, memory_order_relaxed);
    uint32_t kept = total < WATCH_RING ? total : WATCH_RING;
    fprintf(stderr, "[watch-for] scanning %u hits for stores to [0x%llx,0x%llx)\n",
            kept, (unsigned long long)addr, (unsigned long long)(addr + 8));
    int found = 0;
    for (uint32_t k = 0; k < kept; k++) {
        uint32_t i = (total - kept + k) % WATCH_RING;
        struct watch_hit *h = &watch_ring[i];
        if (h->addr >= addr - 0x8 && h->addr < addr + 0x10) {
            fprintf(stderr, "[watch-for] #%u addr=0x%llx block_pc=0x%llx x9=0x%llx %s\n",
                    total - kept + k, (unsigned long long)h->addr,
                    (unsigned long long)h->block_pc, (unsigned long long)h->stored,
                    h->c_path == 2 ? "(mem_ptr)" : h->c_path ? "(C)" : "(jit)");
            found++;
        }
    }
    fprintf(stderr, "[watch-for] %d stores overlapping the qword\n", found);
}
void jit_highbit_alert(struct cpu_state *cpu) {
    static int reported = 0;
    if (reported++)
        return;
    fprintf(stderr, "HIGHBITS pc=%#llx sp=%#llx\n",
            (unsigned long long)cpu->pc,
            (unsigned long long)cpu->sp);
    for (int i = 0; i < 31; i++) {
        if ((cpu->regs[i] >> 32) != 0) {
            fprintf(stderr, "  x%d=%#llx\n", i, (unsigned long long)cpu->regs[i]);
        }
    }
}

static void fiber_block_disconnect(struct asbestos *asbestos, struct fiber_block *block);
static void fiber_block_free(struct asbestos *asbestos, struct fiber_block *block);
static void fiber_free_jetsam(struct asbestos *asbestos);
static void fiber_resize_hash(struct asbestos *asbestos, size_t new_size);

#ifdef ISH_JIT
// Every address space, for asbestos_jit_flush(). Lock order: all_lock, then
// an asbestos's jetsam_lock and lock.
static lock_t all_lock = LOCK_INITIALIZER;
static struct list all_asbestos = {&all_asbestos, &all_asbestos};
#endif

struct asbestos *asbestos_new(struct mmu *mmu) {
    struct asbestos *asbestos = calloc(1, sizeof(struct asbestos));
    asbestos->mmu = mmu;
    fiber_resize_hash(asbestos, FIBER_INITIAL_HASH_SIZE);
    asbestos->page_hash = calloc(FIBER_PAGE_HASH_SIZE, sizeof(*asbestos->page_hash));
    list_init(&asbestos->jetsam);
    lock_init(&asbestos->lock);
    wrlock_init(&asbestos->jetsam_lock);
    atomic_init(&asbestos->invalidate_gen, 0);
    atomic_init(&asbestos->jit_active_threads, 0);
    atomic_init(&asbestos->jetsam_gen, 0);
#ifdef ISH_JIT
    lock(&all_lock);
    list_add(&all_asbestos, &asbestos->all);
    unlock(&all_lock);
#endif
    return asbestos;
}

void asbestos_free(struct asbestos *asbestos) {
#ifdef ISH_JIT
    lock(&all_lock);
    list_remove(&asbestos->all);
    unlock(&all_lock);
#endif
    for (size_t i = 0; i < asbestos->hash_size; i++) {
        struct fiber_block *block, *tmp;
        if (list_null(&asbestos->hash[i]))
            continue;
        list_for_each_entry_safe(&asbestos->hash[i], block, tmp, chain) {
            fiber_block_free(asbestos, block);
        }
    }
    fiber_free_jetsam(asbestos);
#ifdef ISH_JIT
    jit_asbestos_free(asbestos);
#endif
    free(asbestos->page_hash);
    free(asbestos->hash);
    free(asbestos);
}

static inline struct list *blocks_list(struct asbestos *asbestos, page_t page, int i) {
    // TODO is this a good hash function?
    return &asbestos->page_hash[page % FIBER_PAGE_HASH_SIZE].blocks[i];
}

void asbestos_invalidate_range(struct asbestos *absestos, page_t start, page_t end) {
    // [T-ish-mm-double-destroy-crash] Under CLONE_VM exit_group races the
    // second cleanup path may run pt_unmap_always after asbestos has already
    // been freed and nulled (see mem_destroy). Treat as no-op — the freed
    // asbestos had already been invalidated by the winning cleanup.
    if (absestos == NULL) return;
    lock(&absestos->lock);
    bool did_invalidate = false;
    struct fiber_block *block, *tmp;
    if (end - start >= FIBER_PAGE_HASH_SIZE) {
        // Every page of a large range maps onto some bucket, and each bucket
        // holds the blocks of *all* pages congruent to it: walking page by
        // page would rescan each bucket (end - start) / FIBER_PAGE_HASH_SIZE
        // times. Sweep every bucket once and keep the blocks whose page is in
        // range instead.
        for (size_t b = 0; b < FIBER_PAGE_HASH_SIZE; b++) {
            for (int i = 0; i <= 1; i++) {
                struct list *blocks = &absestos->page_hash[b].blocks[i];
                if (list_null(blocks))
                    continue;
                list_for_each_entry_safe(blocks, block, tmp, page[i]) {
                    page_t owner = i == 0 ? PAGE(block->addr) : PAGE(block->end_addr);
                    if (owner < start || owner >= end)
                        continue;
                    fiber_block_disconnect(absestos, block);
                    block->is_jetsam = true;
                    list_add(&absestos->jetsam, &block->jetsam);
                    did_invalidate = true;
                }
            }
        }
        start = end;  // nothing left for the per-page walk
    }
    for (page_t page = start; page < end; page++) {
        for (int i = 0; i <= 1; i++) {
            struct list *blocks = blocks_list(absestos, page, i);
            if (list_null(blocks))
                continue;
            list_for_each_entry_safe(blocks, block, tmp, page[i]) {
                // blocks_list() is a hash bucket shared by every page with the
                // same page % FIBER_PAGE_HASH_SIZE. Only drop the blocks that
                // live on this page: invalidating a heap page must not throw
                // away unrelated code that happens to share its bucket.
                page_t owner = i == 0 ? PAGE(block->addr) : PAGE(block->end_addr);
                if (owner != page)
                    continue;
                fiber_block_disconnect(absestos, block);
                block->is_jetsam = true;
                list_add(&absestos->jetsam, &block->jetsam);
                did_invalidate = true;
            }
        }
    }
    if (did_invalidate)
        atomic_fetch_add_explicit(&absestos->invalidate_gen, 1, memory_order_release);
    unlock(&absestos->lock);
}

void asbestos_invalidate_page(struct asbestos *asbestos, page_t page) {
    // [T-ish-mm-double-destroy-crash] See asbestos_invalidate_range —
    // a racing exit_group cleanup can reach this after asbestos was freed.
    if (asbestos == NULL) return;
    // Fast path: skip lock if no blocks exist on this page.
    // page_hash is only modified under asbestos->lock, and list_null is a
    // single pointer read, so a racy false-negative just means we take
    // the slow path unnecessarily (safe). A false-positive is impossible
    // because blocks are always added before being linked into page_hash.
    for (int i = 0; i <= 1; i++) {
        struct list *blocks = blocks_list(asbestos, page, i);
        if (!list_null(blocks))
            goto slow_path;
    }
    return;
slow_path:
    asbestos_invalidate_range(asbestos, page, page + 1);
}
void asbestos_invalidate_all(struct asbestos *asbestos) {
    // [T-ish-mm-double-destroy-crash] Safe no-op after cleanup race.
    if (asbestos == NULL) return;
    lock(&asbestos->lock);
    bool did_invalidate = false;
    struct fiber_block *block, *tmp;
    for (size_t bucket = 0; bucket < FIBER_PAGE_HASH_SIZE; bucket++) {
        for (int i = 0; i <= 1; i++) {
            struct list *blocks = &asbestos->page_hash[bucket].blocks[i];
            if (list_null(blocks))
                continue;
            list_for_each_entry_safe(blocks, block, tmp, page[i]) {
                fiber_block_disconnect(asbestos, block);
                block->is_jetsam = true;
                list_add(&asbestos->jetsam, &block->jetsam);
                did_invalidate = true;
            }
        }
    }
    if (did_invalidate)
        atomic_fetch_add_explicit(&asbestos->invalidate_gen, 1, memory_order_release);
    unlock(&asbestos->lock);
}

#ifdef ISH_JIT
// The JIT's code region is full: invalidate every block holding code in it
// or waiting to be hot, in every address space, and free those no thread is
// running. The rest go
// with their address space's jetsam; the last one freed lets the JIT reuse
// the region (jit.c, "recycling"). Call with no asbestos lock held and
// outside guest code.
static void asbestos_jit_flush(void) {
    lock(&all_lock);
    struct asbestos *asbestos;
    list_for_each_entry(&all_asbestos, asbestos, all) {
        lock(&asbestos->lock);
        bool did_invalidate = false;
        for (size_t bucket = 0; bucket < FIBER_PAGE_HASH_SIZE; bucket++) {
            struct list *blocks = &asbestos->page_hash[bucket].blocks[0];
            if (list_null(blocks))
                continue;
            struct fiber_block *block, *tmp;
            list_for_each_entry_safe(blocks, block, tmp, page[0]) {
                // Blocks waiting to be hot go too: compiled again, they
                // cost little, and their gadgets go back to the heap.
                if (!jit_block_holds_code(block) && !jit_block_waits(block))
                    continue;
                fiber_block_disconnect(asbestos, block);
                block->is_jetsam = true;
                list_add(&asbestos->jetsam, &block->jetsam);
                did_invalidate = true;
            }
        }
        if (did_invalidate)
            atomic_fetch_add_explicit(&asbestos->invalidate_gen, 1, memory_order_release);
        unlock(&asbestos->lock);
        if (did_invalidate && write_wrtrylock(&asbestos->jetsam_lock)) {
            lock(&asbestos->lock);
            fiber_free_jetsam(asbestos);
            unlock(&asbestos->lock);
            write_wrunlock(&asbestos->jetsam_lock);
        }
    }
    unlock(&all_lock);
}
#endif

static struct fiber_block *fiber_lookup(struct asbestos *asbestos, addr_t addr);
#if defined(GUEST_ARM64) && !defined(DISABLE_BLOCK_CHAINING)
static void fiber_prechain_same_page(struct asbestos *asbestos, struct fiber_block *block);
#endif

static void fiber_resize_hash(struct asbestos *asbestos, size_t new_size) {
    TRACE_(verbose, "%d resizing hash to %lu, using %lu bytes for gadgets\n", current_pid(), new_size, asbestos->mem_used);
    struct list *new_hash = calloc(new_size, sizeof(struct list));
    for (size_t i = 0; i < asbestos->hash_size; i++) {
        if (list_null(&asbestos->hash[i]))
            continue;
        struct fiber_block *block, *tmp;
        list_for_each_entry_safe(&asbestos->hash[i], block, tmp, chain) {
            list_remove(&block->chain);
            list_init_add(&new_hash[fiber_block_hash(block->addr, new_size)], &block->chain);
        }
    }
    free(asbestos->hash);
    asbestos->hash = new_hash;
    asbestos->hash_size = new_size;
}

static void fiber_insert(struct asbestos *asbestos, struct fiber_block *block) {
    asbestos->mem_used += block->used;
    asbestos->num_blocks++;
    // target an average hash chain length of 1-2
    if (asbestos->num_blocks >= asbestos->hash_size * 2)
        fiber_resize_hash(asbestos, asbestos->hash_size * 2);

    list_init_add(&asbestos->hash[fiber_block_hash(block->addr, asbestos->hash_size)], &block->chain);
    list_init_add(blocks_list(asbestos, PAGE(block->addr), 0), &block->page[0]);
    if (PAGE(block->addr) != PAGE(block->end_addr))
        list_init_add(blocks_list(asbestos, PAGE(block->end_addr), 1), &block->page[1]);
#if defined(GUEST_ARM64) && !defined(DISABLE_BLOCK_CHAINING)
    // No-chain gadgets decode jump operands as guest PCs, never host pointers.
    // The build-time prohibition wins over both default and explicit env opt-ins.
    if (arm64_eager_prechain_enabled)
        fiber_prechain_same_page(asbestos, block);
#endif
}

static struct fiber_block *fiber_lookup(struct asbestos *asbestos, addr_t addr) {
    struct list *bucket = &asbestos->hash[fiber_block_hash(addr, asbestos->hash_size)];
    if (list_null(bucket))
        return NULL;
    struct fiber_block *block;
    list_for_each_entry(bucket, block, chain) {
        if (block->addr == addr)
            return block;
    }
    return NULL;
}

#ifdef GUEST_ARM64
#define ARM64_FAKE_IP_MASK UINT64_C(0x0000ffffffffffff)
#define ARM64_FAKE_IP_TAG (UINT64_C(1) << 63)
#define ARM64_EAGER_PRECHAIN_INCOMING_SCAN_LIMIT 2

static bool arm64_fake_jump_target(unsigned long jump_ip, addr_t *target_addr) {
    if ((jump_ip & ARM64_FAKE_IP_TAG) == 0)
        return false;
    *target_addr = (addr_t)(jump_ip & ARM64_FAKE_IP_MASK);
    return true;
}

#ifndef DISABLE_BLOCK_CHAINING
static bool fiber_prechain_patch_slot(struct fiber_block *source, int i, struct fiber_block *target) {
    if (source->jump_ip[i] == NULL || !source->jump_ip_is_fake[i] ||
            source->is_jetsam || target->is_jetsam)
        return false;
    addr_t target_addr;
    if (!arm64_fake_jump_target(*source->jump_ip[i], &target_addr))
        return false;
    if (target_addr != target->addr || PAGE(source->addr) != PAGE(target->addr))
        return false;
#ifdef ISH_JIT
    if (!jit_chain_ok(source, i, target)) {
        if (jit_chain_refused(source, i, target)) {
            // The slot remains fake, but the native alternate is a real
            // pointer and needs the same invalidation ownership as a chain.
            list_remove_safe(&source->jumps_from_links[i]);
            list_add(&target->jumps_from[i], &source->jumps_from_links[i]);
        }
        return false;
    }
    list_remove_safe(&source->jumps_from_links[i]);
#endif
    *source->jump_ip[i] = (unsigned long) target->code;
#ifdef ISH_JIT
    jit_link(source, i, target);
#endif
    source->jump_ip_is_fake[i] = false;
    list_add(&target->jumps_from[i], &source->jumps_from_links[i]);
    return true;
}

static void fiber_prechain_outgoing_same_page(struct asbestos *asbestos, struct fiber_block *block) {
    // Patch newly inserted same-page outgoing edges to already-compiled
    // whole-block starts. This deliberately writes only block->code pointers
    // into existing jump_ip slots; it does not create interior targets.
    for (int i = 0; i <= 1; i++) {
        if (block->jump_ip[i] == NULL)
            continue;
        addr_t target_addr;
        if (!arm64_fake_jump_target(*block->jump_ip[i], &target_addr))
            continue;
        if (PAGE(block->addr) != PAGE(target_addr))
            continue;
        ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_attempts);
        ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_outgoing_attempts);
        struct fiber_block *target = fiber_lookup(asbestos, target_addr);
        if (target == NULL)
            continue;
        if (fiber_prechain_patch_slot(block, i, target)) {
            ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_patches);
            ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_outgoing_patches);
        }
    }
}

static void fiber_prechain_incoming_same_page(struct asbestos *asbestos, struct fiber_block *block) {
    // Patch existing same-page source blocks that were compiled before this
    // target. Keep the scan bounded to avoid O(blocks-per-page^2) compile-time
    // behavior on dense code pages; the newest blocks are at the list head and
    // are the most likely direct predecessors. Only still-fake slots are
    // considered, so each source link is owned by at most one target list.
    // Unlike outgoing prechain, this mutates older blocks that another guest
    // thread may already be executing. Keep the opt-in path single-threaded.
    if (__atomic_load_n(&asbestos->active_threads, __ATOMIC_RELAXED) > 1)
        return;
    struct list *sources = blocks_list(asbestos, PAGE(block->addr), 0);
    if (list_null(sources))
        return;
    struct fiber_block *source;
    unsigned scanned = 0;
    list_for_each_entry(sources, source, page[0]) {
        if (source == block)
            continue;
        if (scanned++ >= ARM64_EAGER_PRECHAIN_INCOMING_SCAN_LIMIT)
            break;
        for (int i = 0; i <= 1; i++) {
            if (source->jump_ip[i] == NULL)
                continue;
            addr_t target_addr;
            if (!arm64_fake_jump_target(*source->jump_ip[i], &target_addr))
                continue;
            if (target_addr != block->addr)
                continue;
            ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_attempts);
            ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_incoming_attempts);
            if (fiber_prechain_patch_slot(source, i, block)) {
                ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_patches);
                ARM64_BLOCK_STAT_INC(arm64_block_stats_prechain_incoming_patches);
            }
        }
    }
}

static void fiber_prechain_same_page(struct asbestos *asbestos, struct fiber_block *block) {
    fiber_prechain_outgoing_same_page(asbestos, block);
    if (arm64_eager_prechain_incoming_enabled)
        fiber_prechain_incoming_same_page(asbestos, block);
}
#endif // !DISABLE_BLOCK_CHAINING
#endif // GUEST_ARM64

static struct fiber_block *fiber_block_compile(addr_t ip, struct tlb *tlb) {
    struct gen_state state;
    TRACE("%d %08x --- compiling:\n", current_pid(), ip);
    gen_start(ip, &state);
#ifdef GUEST_ARM64
    // Pre-built gadget offload (ARM64 only): if a native spec_fn is registered for
    // this function entry, emit one prebuilt gadget covering the whole function
    // instead of the normal gadget stream. Lossless: no registration -> normal
    // compile. State stays in guest semantics (spec_fn only touches cpu/tlb).
    if (!state.oom && native_offload_prebuilt_active()) {
        prebuilt_fn spec = native_offload_prebuilt_lookup(ip);
        if (spec != NULL) {
            gen_prebuilt_block(&state, (void *) spec);
            if (state.oom) {
                free(state.block);
                return NULL;
            }
            gen_end(&state);
            state.block->used = state.capacity;
            return state.block;
        }
    }
#endif
#ifdef ISH_JIT
    struct jit_units *units = jit_units_begin(ip);
#endif
    while (!state.oom) {
#ifdef ISH_JIT
        struct jit_step step = jit_step_begin(&state);
        bool more = gen_step(&state, tlb);
        jit_step_end(units, &step, &state, more, tlb);
        if (!more) break;
#else
        if (!gen_step(&state, tlb))
            break;
#endif
        // no block should span more than 2 pages
        // guarantee this by limiting total block size to 1 page
        // TODO refuse to decode implausibly long gadget streams
#ifdef GUEST_ARM64
        if (state.internal_continue_segment_budget != 0 &&
                state.ip - state.internal_continue_segment_start >=
                    state.internal_continue_segment_budget * 4) {
            gen_exit(&state);
            break;
        }
#endif
        if (state.ip - ip >= PAGE_SIZE - 15) {
            gen_exit(&state);
            break;
        }
    }
    if (state.oom) {
        free(state.block);
        return NULL;
    }
    gen_end(&state);
    assert(state.ip - ip <= PAGE_SIZE);
#ifdef GUEST_ARM64
    ARM64_BLOCK_STAT_INC(arm64_block_stats_compiled);
    ARM64_BLOCK_STAT_ADD(arm64_block_stats_code_words, state.size);
    ARM64_BLOCK_STAT_ADD(arm64_block_stats_guest_bytes, state.ip - ip);
    if (state.jump_ip[0] != 0)
        ARM64_BLOCK_STAT_INC(arm64_block_stats_jump0);
    if (state.jump_ip[1] != 0)
        ARM64_BLOCK_STAT_INC(arm64_block_stats_jump1);
#endif
    state.block->used = state.capacity;
#ifdef ISH_JIT
    jit_block(state.block, units);
#endif
    return state.block;
}

#ifdef GUEST_ARM64
// W^X compile wrapper. Guest JITs (bun/JSC) patch their code pages in place
// (inline caches, repatched branches). Without protection, a block compiled
// while such a patch is mid-flight caches torn bytes and keeps executing them
// (root cause of the claude-cli crashes that ISH_NO_BLOCK_CACHE=2 made
// disappear). Protocol:
//   1. Mark the page P_CODE + bump mmu->changes BEFORE reading guest bytes.
//      Every thread's cached writable TLB entry for the page goes stale, so
//      any store now takes the mem_ptr write-miss path, which invalidates the
//      page's blocks, clears P_CODE, and bumps mmu->changes again.
//   2. Compile.
//   3. Verify (seqlock): if mmu->changes moved or P_CODE was cleared, a store
//      may have landed mid-read — discard the block and retry.
// Called under asbestos->lock (compile+insert are already serialized there).
_Atomic uint64_t st_wx_marks = 0, st_wx_retries = 0, st_wx_giveups = 0;
extern _Atomic uint64_t st_wx_clears;  // kernel/memory.c: stores that unprotected a code page
void dump_wx_stats(void) {
    const char *e = getenv("ISH_WX_STATS");
    if (!e || e[0] != '1') return;
    fprintf(stderr, "[wx] marks=%llu clears=%llu retries=%llu giveups=%llu\n",
            (unsigned long long)st_wx_marks, (unsigned long long)st_wx_clears,
            (unsigned long long)st_wx_retries, (unsigned long long)st_wx_giveups);
}
static struct fiber_block *fiber_block_compile_protected(struct asbestos *asbestos, addr_t ip, struct tlb *tlb) {
    struct mmu *mmu = asbestos->mmu;
    for (int attempt = 0; ; attempt++) {
        int marked = mmu_mark_code_page(mmu, PAGE(ip));
        if (marked < 0)
            return fiber_block_compile(ip, tlb);  // page unmapped: nothing to protect
        if (marked > 0)
            atomic_fetch_add_explicit(&st_wx_marks, 1, memory_order_relaxed);
        uint64_t gen = __atomic_load_n(&mmu->changes, __ATOMIC_ACQUIRE);
        struct fiber_block *block = fiber_block_compile(ip, tlb);
        if (block == NULL)
            return NULL;
        bool crossed = PAGE(ip) != PAGE(block->end_addr);
        if (crossed && mmu_mark_code_page(mmu, PAGE(block->end_addr)) > 0) {
            // Tail page was unprotected while we read it; now that it's
            // marked, recompile so both pages are covered by the seqlock.
            fiber_block_free(NULL, block);
            continue;
        }
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (__atomic_load_n(&mmu->changes, __ATOMIC_ACQUIRE) == gen &&
                mmu_code_page_intact(mmu, PAGE(ip)) &&
                (!crossed || mmu_code_page_intact(mmu, PAGE(block->end_addr))))
            return block;
        if (attempt >= 16) {
            atomic_fetch_add_explicit(&st_wx_giveups, 1, memory_order_relaxed);
            return block;  // pathological churn; accept (pre-W^X behavior)
        }
        atomic_fetch_add_explicit(&st_wx_retries, 1, memory_order_relaxed);
        fiber_block_free(NULL, block);
    }
}
#endif

// Remove all pointers to the block. It can't be freed yet because another
// thread may be executing it.
static void fiber_block_disconnect(struct asbestos *asbestos, struct fiber_block *block) {
    if (asbestos != NULL) {
        asbestos->mem_used -= block->used;
        asbestos->num_blocks--;
    }
    list_remove(&block->chain);
    for (int i = 0; i <= 1; i++) {
        list_remove_safe(&block->page[i]);
        if (!list_null(&block->jumps_from_links[i])) {
            if (block->jump_ip[i] != NULL) {
                *block->jump_ip[i] = block->old_jump_ip[i];
#ifdef ISH_JIT
                jit_unlink(block, i);
#endif
#ifdef GUEST_ARM64
                block->jump_ip_is_fake[i] = true;
#endif
            }
            list_remove(&block->jumps_from_links[i]);
        }

        struct fiber_block *prev_block, *tmp;
        list_for_each_entry_safe(&block->jumps_from[i], prev_block, tmp, jumps_from_links[i]) {
            if (prev_block->jump_ip[i] != NULL) {
                *prev_block->jump_ip[i] = prev_block->old_jump_ip[i];
#ifdef ISH_JIT
                jit_unlink(prev_block, i);
#endif
#ifdef GUEST_ARM64
                prev_block->jump_ip_is_fake[i] = true;
#endif
            }
            list_remove(&prev_block->jumps_from_links[i]);
        }
    }
}

static void fiber_block_free(struct asbestos *asbestos, struct fiber_block *block) {
    fiber_block_disconnect(asbestos, block);
#ifdef ISH_JIT
    jit_block_free(block);
#endif
    free(block);
}

static void fiber_free_jetsam(struct asbestos *asbestos) {
    struct fiber_block *block, *tmp;
    list_for_each_entry_safe(&asbestos->jetsam, block, tmp, jetsam) {
        list_remove(&block->jetsam);
#ifdef ISH_JIT
        jit_block_free(block);
#endif
        free(block);
    }
}

int fiber_enter(struct fiber_block *block, struct fiber_frame *frame, struct tlb *tlb);
static int cpu_single_step(struct cpu_state *cpu, struct tlb *tlb);

static inline size_t fiber_cache_hash(addr_t ip) {
    return (ip ^ (ip >> 12)) & (FIBER_CACHE_SIZE - 1);
}

static inline unsigned asbestos_invalidate_gen_load(struct asbestos *asbestos) {
    return atomic_load_explicit(&asbestos->invalidate_gen, memory_order_acquire);
}

static int cpu_step_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    struct asbestos *asbestos = cpu->mmu->asbestos;

    // Hold jetsam_lock read during JIT execution.
    // This prevents jetsam cleanup from freeing blocks while we're executing them.
    read_wrlock(&asbestos->jetsam_lock);

    // Use persistent block cache and frame from TLB; invalidate when blocks are jetsam'd.
    unsigned invalidate_gen = asbestos_invalidate_gen_load(asbestos);
    bool caches_stale = (tlb->block_cache_gen != invalidate_gen);
    struct fiber_block **cache = tlb->block_cache;
    if (caches_stale) {
        memset(cache, 0, sizeof(tlb->block_cache));
        tlb->block_cache_gen = invalidate_gen;
    }

    // Use persistent frame from TLB (avoids malloc/free + ret_cache zeroing)
    struct fiber_frame *frame = tlb->frame;
    if (frame == NULL) {
        frame = calloc(1, sizeof(struct fiber_frame));
        if (frame == NULL) {
            read_wrunlock(&asbestos->jetsam_lock);
            return INT_OOM;
        }
        tlb->frame = frame;
    } else if (caches_stale) {
        // ret_cache holds pointers into block->code; must clear on invalidation
        memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
    }
    frame->last_block = NULL;
    frame->cpu = *cpu;
    assert(asbestos->mmu == cpu->mmu);
    // Every 1024 blocks the thread leaves for the timer (INT_TIMER), letting
    // go of its address space's locks. Chained gadgets and native code count
    // the blocks they run themselves and come back here when the count is a
    // multiple of 1024, after which this loop's own count is one past it: so
    // the timer is due once the count has crossed into another 1024, wherever
    // it was counted.
    uint32_t tick = (uint32_t) frame->cpu.cycle >> 10;

    int interrupt = INT_NONE;
    int crash_retry_count = 0;
    while (interrupt == INT_NONE) {
        // Check if blocks were invalidated since last check (e.g. CoW by another thread).
        // This must be inside the loop, not just at function entry, because invalidation
        // can happen while we're in the JIT cycle (between fiber_enter calls).
        invalidate_gen = asbestos_invalidate_gen_load(asbestos);
        if (tlb->block_cache_gen != invalidate_gen) {
            memset(cache, 0, sizeof(tlb->block_cache));
            tlb->block_cache_gen = invalidate_gen;
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            // Any last_block pointer may now refer to a jetsam'd/stale fiber.
            // Drop it whenever invalidate_gen changes, just like other cache
            // invalidation paths below.
            frame->last_block = NULL;
        }

        addr_t ip = CPU_IP(&frame->cpu);
        pc_trace_record(ip);
        // Guard: null guest PC means corrupted state (e.g., branch to unmapped
        // address 0). Return INT_GPF instead of trying to compile/execute.
        if (ip == 0) {
            frame->cpu.segfault_addr = 0;
            interrupt = INT_GPF;
            break;
        }
#ifdef GUEST_ARM64
        // Guest PC with bits 48+ set (a fake_ip tag or sentinel pointer that
        // leaked through guest memory): fault at the canonical address
        // instead of looping on fiber_block_compile at an unmappable PC.
        if (ip & 0xffff000000000000ULL && ip != PREBUILT_SENTINEL) {
            frame->cpu.segfault_addr = ip;
            frame->cpu.segfault_was_write = 0;
            frame->cpu.pc = ip & 0xffffffffffffULL;
            interrupt = INT_GPF;
            break;
        }
        // --- Mixed execution: return from a nested prebuilt-gadget call ---
        // A prebuilt spec_fn that hit a guest bl/blr set LR to PREBUILT_SENTINEL
        // and re-entered the dispatch loop to run the callee. When the callee
        // returns (guest PC == sentinel), unwind back to prebuilt_call so the
        // spec_fn can continue from where the call was.
        if (ip == PREBUILT_SENTINEL) {
            interrupt = INT_PREBUILT_RET;
            break;
        }
        // --- Pluggable native offload (ARM64 guest only) ---
        // If a native handler is registered for this guest PC, run it instead
        // of compiling/dispatching the guest function. Lossless: when nothing
        // is registered, no target matches, or a handler declines, we fall
        // through to the normal gadget path below.
        if (native_offload_sym_active()) {
            // Refresh TLB before any bypass translation: after fork/mmap the
            // page table may have changed and stale entries point into the
            // parent's CoW pages. Handlers do value-copy that needs fresh TLB.
            if (tlb->mem_changes != __atomic_load_n(&tlb->mmu->changes, __ATOMIC_ACQUIRE)) {
                tlb_flush(tlb);
                memset(cache, 0, sizeof(tlb->block_cache));
                tlb->block_cache_gen = asbestos_invalidate_gen_load(asbestos);
                memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                frame->last_block = NULL;
            }
            if (native_offload_sym_dispatch(ip, &frame->cpu, tlb)) {
                // Handler advanced cpu->pc. Keep dispatch-loop state consistent
                // (poke/timer checks the gadget path would do) and re-enter.
                frame->last_block = NULL;
                if (__atomic_exchange_n(frame->cpu.poked_ptr, false, __ATOMIC_ACQUIRE))
                    interrupt = INT_TIMER;
                else if ((uint32_t) ++frame->cpu.cycle >> 10 != tick)
                    interrupt = INT_TIMER;
                continue;
            }
        }
#endif

        // Optional tracepoint at block entry. This complements per-instruction
        // trace gadgets and helps when a targeted PC only appears as a block
        // entry (or when the matching instruction exits the block).
        if (asbestos_should_trace_guest_pc(ip))
            jit_trace_regs(&frame->cpu);
        size_t cache_index = fiber_cache_hash(ip);
        struct fiber_block *block = cache[cache_index];
        ARM64_BLOCK_STAT_INC(arm64_block_stats_entries);
        if (block == NULL || block->addr != ip) {
            ARM64_BLOCK_STAT_INC(arm64_block_stats_cache_misses);
            lock(&asbestos->lock);
            block = fiber_lookup(asbestos, ip);
            if (block == NULL) {
#ifdef GUEST_ARM64
                block = fiber_block_compile_protected(asbestos, ip, tlb);
#else
                block = fiber_block_compile(ip, tlb);
#endif
                if (block == NULL) {
                    unlock(&asbestos->lock);
                    interrupt = INT_OOM;
                    break;
                }
                fiber_insert(asbestos, block);
            } else {
                TRACE("%d %08x --- missed cache\n", current_pid(), ip);
            }
            cache[cache_index] = block;
            unlock(&asbestos->lock);
        } else {
            ARM64_BLOCK_STAT_INC(arm64_block_stats_cache_hits);
        }
#ifdef ISH_JIT
        if (jit_block_wants_code(block)) {
            // Replace it like an invalidation would: threads still running
            // it keep it until the jetsam goes, their caches drop it.
            lock(&asbestos->lock);
            if (!block->is_jetsam) {
                jit_compile_hot = true;
                struct fiber_block *fresh = fiber_block_compile_protected(asbestos, ip, tlb);
                jit_compile_hot = false;
                if (fresh != NULL) {
                    fiber_block_disconnect(asbestos, block);
                    block->is_jetsam = true;
                    list_add(&asbestos->jetsam, &block->jetsam);
                    atomic_fetch_add_explicit(&asbestos->invalidate_gen, 1, memory_order_release);
                    fiber_insert(asbestos, fresh);
                    memset(cache, 0, sizeof(tlb->block_cache));
                    tlb->block_cache_gen = asbestos_invalidate_gen_load(asbestos);
                    memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
                    frame->last_block = NULL;
                    cache[cache_index] = fresh;
                    block = fresh;
                }
            }
            unlock(&asbestos->lock);
        }
#endif
        struct fiber_block *last_block = frame->last_block;
        if (last_block != NULL &&
                !last_block->is_jetsam && !block->is_jetsam &&
#ifdef GUEST_ARM64
                (last_block->jump_ip_is_fake[0] ||
                 last_block->jump_ip_is_fake[1])
#else
                (last_block->jump_ip[0] != NULL ||
                 last_block->jump_ip[1] != NULL)
#endif
                ) {
            ARM64_BLOCK_STAT_INC(arm64_block_stats_chain_attempts);
            if (trylock(&asbestos->lock) == 0) {
                // can't mint new pointers to a block that has been marked jetsam
                // and is thus assumed to have no pointers left
                if (!last_block->is_jetsam && !block->is_jetsam) {
                    for (int i = 0; i <= 1; i++) {
                        if (last_block->jump_ip[i] == NULL)
                            continue;
#ifdef GUEST_ARM64
                        if (!last_block->jump_ip_is_fake[i])
                            continue;
                        addr_t target_addr;
                        if (!arm64_fake_jump_target(*last_block->jump_ip[i], &target_addr) ||
                                target_addr != block->addr)
                            continue;
#else
                        if ((*last_block->jump_ip[i] & 0xffffffff) != block->addr)
                            continue;
#endif
#ifdef ISH_JIT
                        if (!jit_chain_ok(last_block, i, block)) {
                            if (jit_chain_refused(last_block, i, block)) {
                                // A refused edge still owns an alternate
                                // code pointer. Disconnect it before its
                                // target is reclaimed; repeated retries must
                                // not insert the same list node twice.
                                list_remove_safe(&last_block->jumps_from_links[i]);
                                list_add(&block->jumps_from[i], &last_block->jumps_from_links[i]);
                            }
                            continue;
                        }
                        list_remove_safe(&last_block->jumps_from_links[i]);
                        jit_link(last_block, i, block);
#endif
                        *last_block->jump_ip[i] = (unsigned long) block->code;
#ifdef GUEST_ARM64
                        last_block->jump_ip_is_fake[i] = false;
#endif
                        ARM64_BLOCK_STAT_INC(arm64_block_stats_chain_patches);
                        if (i == 0)
                            ARM64_BLOCK_STAT_INC(arm64_block_stats_chain_patch_slot0);
                        else
                            ARM64_BLOCK_STAT_INC(arm64_block_stats_chain_patch_slot1);
                        if (PAGE(last_block->addr) == PAGE(block->addr))
                            ARM64_BLOCK_STAT_INC(arm64_block_stats_chain_patch_same_page);
                        else
                            ARM64_BLOCK_STAT_INC(arm64_block_stats_chain_patch_cross_page);
                        list_add(&block->jumps_from[i], &last_block->jumps_from_links[i]);
                    }
                }
                unlock(&asbestos->lock);
            }
        }
        frame->last_block = block;

        // block may be jetsam, but that's ok, because it can't be freed until
        // every thread on this asbestos is not executing anything

        TRACE("%d %08x --- cycle %ld\n", current_pid(), ip, frame->cpu.cycle);

        // Save a fallback block-start PC for crash recovery. Memory gadgets
        // update frame->jit_saved_pc to the precise faultable instruction so
        // host SIGSEGV/SIGBUS recovery does not re-run earlier side effects.
        jit_saved_pc = frame->cpu.pc;
        frame->jit_saved_pc = frame->cpu.pc;

#ifdef GUEST_ARM64
        blk_prof_record(tlb, block);
#endif
#ifdef ISH_JIT
        frame->native_fault_host_pc = 0;
        jit_active_frame = frame;
        jit_exec_ready();
#endif
        in_jit = 1;
        interrupt = fiber_enter(block, frame, tlb);
        in_jit = 0;
#ifdef ISH_JIT
        frame->native_fault_host_pc = 0;
        jit_active_frame = NULL;
#endif

        // Check if fiber_enter returned due to a JIT crash (signal handler
        // redirected PC to jit_crash_trampoline which returns INT_JIT_CRASH).
        // The signal handler already set cpu->segfault_addr, cpu->pc, etc.
        if (interrupt == INT_JIT_CRASH) {
            // Flush all caches to get fresh host pointers.
            tlb_flush(tlb);
            memset(cache, 0, sizeof(tlb->block_cache));
            tlb->block_cache_gen = asbestos_invalidate_gen_load(asbestos);
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            frame->last_block = NULL;

            crash_retry_count++;
            if (crash_retry_count >= 16) {
                // Too many consecutive crashes — escalate to INT_GPF for handle_interrupt
                interrupt = INT_GPF;
                crash_retry_count = 0;
            } else {
                // Retry: convert to INT_NONE so the loop continues
                interrupt = INT_NONE;
            }
        } else {
            crash_retry_count = 0;
        }

        // Guest writes may modify code (HotSpot inline-cache/nmethod patching,
        // JITs, trampolines). Drop compiled blocks for the last written page at
        // block boundaries so later execution sees freshly translated bytes.
        // tlb->dirty_page is page-aligned (not PAGE()-shifted).
        if (tlb->dirty_page != TLB_PAGE_EMPTY) {
            asbestos_invalidate_page(asbestos, PAGE(tlb->dirty_page));
            tlb->dirty_page = TLB_PAGE_EMPTY;
        }

        // (debug trace removed)

        // Check if page table changed (mmap/munmap by another thread) EVERY BLOCK.
        if (tlb->mem_changes != __atomic_load_n(&tlb->mmu->changes, __ATOMIC_ACQUIRE)) {
            tlb_flush(tlb);
            memset(cache, 0, sizeof(tlb->block_cache));
            tlb->block_cache_gen = asbestos_invalidate_gen_load(asbestos);
            memset(frame->ret_cache, 0, sizeof(frame->ret_cache));
            frame->last_block = NULL;
        }

        // Most block boundaries have no pending poke. Avoid an exclusive
        // read/modify/write in that case; the exchange still consumes a real
        // poke with acquire ordering. A poke arriving after a false load stays
        // set for the next boundary, just as one arriving after the exchange.
        if (interrupt == INT_NONE &&
                __atomic_load_n(frame->cpu.poked_ptr, __ATOMIC_RELAXED) &&
                __atomic_exchange_n(frame->cpu.poked_ptr, false, __ATOMIC_ACQUIRE))
            interrupt = INT_TIMER;
        if (interrupt == INT_NONE && (uint32_t) ++frame->cpu.cycle >> 10 != tick)
            interrupt = INT_TIMER;
        // PC histogram: sample on every block exit (not just timer ticks).
        // Weight by guest insn count of the block just executed; this gives
        // the per-insn share rather than per-block-dispatch share.
        // Chained blocks skip this loop entirely — but V8 jitless interp
        // dispatch ends in computed-goto (gret, unchainable) so V8 ranges
        // remain fully visible. Other code (loops with direct jumps) gets
        // chained and becomes invisible, biasing the histogram TOWARD V8.
        // Therefore the V8 share measured here is a lower bound on V8's
        // true insn-level share.
        if (pc_hist_on() && frame->last_block != NULL) {
            struct fiber_block *b = frame->last_block;
            uint64_t pc = b->addr;
            uint64_t weight = (b->end_addr - b->addr) >> 2;  // insns
            if (weight == 0) weight = 1;
            if (pc < ((uint64_t)PC_HIST_BUCKETS << PC_HIST_SHIFT))
                atomic_fetch_add_explicit(&pc_hist[pc >> PC_HIST_SHIFT], weight, memory_order_relaxed);
            if (pc_fine_on() && pc >= PC_HIST_FINE_BASE) {
                uint64_t fi = (pc - PC_HIST_FINE_BASE) >> PC_HIST_FINE_SHIFT;
                if (fi < PC_HIST_FINE_N)
                    atomic_fetch_add_explicit(&pc_hist_fine[fi], weight, memory_order_relaxed);
            }
        }
    }
    // _poked is owned by the live poked_ptr channel. Do not restore the stale
    // snapshot captured when this fiber frame was entered.
    bool live_poked = cpu->_poked;
    *cpu = frame->cpu;
    cpu->_poked = live_poked;

    // Release jetsam_lock read. Jetsam cleanup can now proceed.
    read_wrunlock(&asbestos->jetsam_lock);

    return interrupt;
}

static int cpu_single_step(struct cpu_state *cpu, struct tlb *tlb) {
    struct gen_state state;
    gen_start(CPU_IP(cpu), &state);
    if (!state.oom) {
        gen_step(&state, tlb);
        gen_exit(&state);
    }
    if (state.oom) {
        free(state.block);
        return INT_OOM;
    }
    gen_end(&state);

    struct fiber_block *block = state.block;
    struct fiber_frame frame = {.cpu = *cpu};
    int interrupt = fiber_enter(block, &frame, tlb);
    bool live_poked = cpu->_poked;
    *cpu = frame.cpu;
    cpu->_poked = live_poked;
    fiber_block_free(NULL, block);
    if (interrupt == INT_NONE)
        interrupt = INT_DEBUG;
    return interrupt;
}

#ifdef GUEST_ARM64
// Mixed execution: run guest function `target_pc` to completion as threaded-
// code and return its result (guest x0). Called from a prebuilt spec_fn at a
// bl/blr site. The callee runs through the normal dispatch loop; we point its
// return address at PREBUILT_SENTINEL so cpu_step_to_interrupt hands control
// back (INT_PREBUILT_RET) exactly when the callee returns. PC/LR are saved and
// restored so the spec_fn resumes cleanly.
uint64_t prebuilt_call(struct cpu_state *cpu, struct tlb *tlb, addr_t target_pc) {
    // The caller (a prebuilt spec_fn) runs on tlb->frame->cpu, driven by the
    // gadget inside an *outer* cpu_step_to_interrupt. We must run the callee
    // WITHOUT disturbing that outer frame: cpu_step_to_interrupt copies the
    // passed cpu into tlb->frame->cpu and mutates frame->last_block / ret_cache
    // / block_cache_gen as it runs. Reusing the same frame corrupts the outer
    // spec_fn's execution context (observed: PyUnicode_New re-enters itself
    // forever after calling PyMem_RawMalloc). So we swap in a private frame for
    // the duration of the nested call and restore the outer one afterwards.
    struct fiber_frame *outer_frame = tlb->frame;
    tlb->frame = NULL;                   // force a fresh frame to be allocated

    struct cpu_state nested = *cpu;      // callee runs on its own cpu copy
    nested.pc = target_pc;
    nested.regs[30] = PREBUILT_SENTINEL; // callee returns here

    for (;;) {
        int interrupt = cpu_step_to_interrupt(&nested, tlb);
        if (interrupt == INT_PREBUILT_RET)
            break;
        // A syscall/timer/etc. fired inside the callee. Service it the same way
        // the kernel's run loop would, then continue the nested call.
        extern void handle_interrupt(int interrupt);
        nested.trapno = interrupt;
        handle_interrupt(interrupt);
    }

    // Copy back the callee's observable effects (result reg + any caller-saved
    // state the ABI lets a callee clobber). The outer cpu keeps its own pc/lr.
    uint64_t ret = nested.regs[0];
    for (int i = 0; i < 18; i++) cpu->regs[i] = nested.regs[i];  // x0..x17 caller-saved
    cpu->sp = nested.sp;

    // Free the nested frame and restore the outer one.
    if (tlb->frame != NULL && tlb->frame != outer_frame)
        free(tlb->frame);
    tlb->frame = outer_frame;
    return ret;
}
#endif

int cpu_run_to_interrupt(struct cpu_state *cpu, struct tlb *tlb) {
    ish_thread_marker = 1;
    if (cpu->poked_ptr == NULL)
        cpu->poked_ptr = &cpu->_poked;
#ifdef GUEST_ARM64
    if (!blk_prof_ready) {
        pthread_once(&blk_prof_once, blk_prof_init);
        blk_prof_ready = true;
    }
    blk_prof_mapping.valid = false;
    // NOTE: Do NOT invalidate exclusive monitor here.
    // This function is called once, but the inner loop (cpu_step_to_interrupt)
    // calls fiber_enter repeatedly. The LDXR/STXR pair may span multiple
    // fiber_enter calls (unchained blocks). Invalidating here would break
    // LDXR/STXR atomicity across block boundaries.
    // The exclusive monitor is invalidated by STXR itself (success or fail)
    // and by context switches / signal delivery.
#endif
    struct asbestos *asbestos = cpu->mmu->asbestos;
    __atomic_add_fetch(&asbestos->active_threads, 1, __ATOMIC_RELAXED);
    tlb_refresh(tlb, cpu->mmu);
    int interrupt = (CPU_HAS_SINGLE_STEP ? cpu_single_step : cpu_step_to_interrupt)(cpu, tlb);
    cpu->trapno = interrupt;
    __atomic_sub_fetch(&asbestos->active_threads, 1, __ATOMIC_RELAXED);

    lock(&asbestos->lock);
    if (!list_empty(&asbestos->jetsam)) {
        unlock(&asbestos->lock);

        // This runs while task_run_current still holds mem->lock for reading.
        // Do not block here: a concurrent page-fault handler may be queued for
        // mem->lock write, which makes new/read re-entry block on glibc's
        // writer-preferred rwlock and can deadlock with JIT fault retry.
        if (write_wrtrylock(&asbestos->jetsam_lock)) {
            lock(&asbestos->lock);
            fiber_free_jetsam(asbestos);
            unlock(&asbestos->lock);
            write_wrunlock(&asbestos->jetsam_lock);
        }
    } else {
        unlock(&asbestos->lock);
    }
#ifdef ISH_JIT
    if (jit_flush_wanted())
        asbestos_jit_flush();
#endif

    return interrupt;
}

void cpu_poke(struct cpu_state *cpu) {
    __atomic_store_n(cpu->poked_ptr, true, __ATOMIC_SEQ_CST);
}
