#ifndef KERNEL_MM_H
#define KERNEL_MM_H

#include <stdatomic.h>
#include <stddef.h>  // offsetof, for MM_OF_MEM
#include <stdbool.h>
#include "kernel/memory.h"
#include "misc.h"

// Logical committed anonymous guest-page ceiling across all processes.
// Not host RSS, a physical-memory guarantee, or iOS jetsam protection.
// 0 = no logical limit; pressure admission is independently opt-in.
// PROT_NONE reservations are not charged. Default: 1048576 * 4KiB = 4GiB.
#ifndef ANON_MMAP_LIMIT_PAGES
#define ANON_MMAP_LIMIT_PAGES 1048576
#endif

#if ANON_MMAP_LIMIT_PAGES > 0
extern _Atomic long anon_page_count;
// Logical committed anonymous guest pages, not host RSS/physical footprint.
bool anon_pages_reserve(long pages);
void anon_pages_unreserve(long pages);
#endif
static inline bool anon_page_is_charged(unsigned flags) {
    return (flags & P_ANONYMOUS) && (flags & P_RWX);
}

// uses mem.lock instead of having a lock of its own
struct mm {
    atomic_uint refcount;
    struct mem mem;

    // [T-ish-mm-diag] Monotonic identity for the diagnostic log. malloc
    // recycles `struct mm` addresses aggressively (measured: 802 releases
    // over 10 distinct addresses, one reused 394 times), so `mm=%p` alone
    // cannot tell a double-free from a new object at a recycled address —
    // that ambiguity produced the false positive in analysis §12. Every
    // allocation gets its own seq, so "the same seq released twice" is the
    // unambiguous race signal.
    uint64_t seq;

    addr_t vdso; // immutable
    addr_t start_brk; // immutable
    addr_t brk;

    // crap for procfs
    addr_t argv_start;
    addr_t argv_end;
    addr_t env_start;
    addr_t env_end;
    addr_t auxv_start;
    addr_t auxv_end;
    addr_t stack_start;
    struct fd *exefile;

    // Main executable load bias + entry point (ARM64 only — used to
    // precisely identify V8's self-abort BRK site in node at signal time).
    addr_t exe_bias;
    addr_t exe_entry;
};

// [T-ish-mm-diag] Recover the owning mm from its embedded mem. In kernel
// code a `struct mem` only ever exists as `mm->mem` (mm_new / mm_copy are
// the sole mem_init callers), so this is exact — it lets mem_destroy log the
// same seq as the MM-RELEASE line that called it.
#define MM_OF_MEM(memp) ((struct mm *) ((char *) (memp) - offsetof(struct mm, mem)))

// Create a new address space
struct mm *mm_new(void);
// Clone (COW) the address space
struct mm *mm_copy(struct mm *mm);
// Increment the refcount
void mm_retain(struct mm *mem);
// Decrement the refcount, destroy everything in the space if 0
void mm_release(struct mm *mem);
// [T-ish-mm-diag] Tagged variant used by the three known release paths.
void mm_release_from(struct mm *mem, const char *caller);

#endif
