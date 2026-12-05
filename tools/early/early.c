// Early boot hook module.
//
// Mapped by the broker into a *suspended* child, before its loader has run one
// user-mode instruction, and reached from the child's own ntdll file stubs. The
// loader's static import closure therefore passes through the same broker path
// as every later `LoadLibrary` and `CreateFileW`; a profile- or data-drive DLL
// (a venv `.pyd`, a CUDA DLL) no longer has to be readable by the lowbox token.
//
// Freestanding on purpose: no CRT, no kernel32, no static constructors, no TLS.
// Imports are resolved against ntdll by the broker at map time, so nothing is
// loaded here either. Compiled /NODEFAULTLIB /GS-.
//
// The broker owns:
//   * relocations, imports, section protection, and the 14-byte `jmp [rip+0]`
//     written over each patched stub (`SbxEarlyCtl.hooks` is pre-relocated);
//   * `orig_bytes` (a verbatim copy of the stub, self-contained because the
//     SharedUserData address it tests is absolute) and `block`.
// This module owns:
//   * the channel attach (lazy, on the first intercepted call) and the relay.
// A call that the broker answers `PASS`, or any transport failure, falls through
// to the original stub: the lowbox token stays the decider.
//
// Swap of the same protocol as the injected hook (protocol/src/lib.rs), written
// by hand because the Rust crate cannot be used from a CRT-free module.

typedef void *HANDLE;
typedef unsigned long ULONG;
typedef unsigned short USHORT;
typedef unsigned short WCHAR;
typedef unsigned long long ULONG_PTR;
typedef long NTSTATUS;
typedef unsigned char BOOLEAN;
typedef unsigned long long SIZE_T;
typedef long long LONG_PTR;
typedef void *PVOID;

#define NTAPI __stdcall
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#define STATUS_SUCCESS 0
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#define STATUS_TIMEOUT ((NTSTATUS)0x102)

#define PAGE_READWRITE 0x04
#define VIEW_SHARE 2
#define CURRENT_PROCESS ((HANDLE)(LONG_PTR)-1)

#define MAGIC 0x50424253u /* 'SBBP' */
#define VERSION 1
#define KIND_OBJECT_OPEN 21
#define KIND_OBJECT_OPEN_REPLY 22
#define OPEN_FILE 1
#define ACT_ALLOW 0
#define ACT_DENY 1
#define ACT_PASS 2
#define HEADER_LEN 24
#define MAX_PAYLOAD 65536
#define NAME_CAP 60000

/* transport.rs layout */
#define TRANSPORT_MAGIC 0x54584B42u /* 'BKXT' */
#define SLOTS 8
#define SLOT (4 + HEADER_LEN + 4 + MAX_PAYLOAD)
#define TR_HEADER 0x40
#define W2B_OFF TR_HEADER
#define B2W_OFF (W2B_OFF + SLOTS * SLOT)
#define W2B_HEAD 0x08
#define W2B_TAIL 0x10
#define B2W_HEAD 0x18
#define B2W_TAIL 0x20
/* Shared with the injected hook (protocol::transport::CHAN_LOCK_AT): both read
 * the same reply ring, so only one may have a request in flight. */
#define CHAN_LOCK 0x30
/* Set by the injected hook once its detours are live (diagnostic/ordering). */
#define ARMED_AT 0x38

#define CTL_MAGIC 0x314C4354584253ull /* "SBXTCL1" */

#define FILE_BASIC_INFO_SIZE 40
#define FILE_NETWORK_OPEN_INFO_SIZE 56
/* A loader stall longer than this is treated as no answer; the call falls
 * through rather than wedging the process. */
#define REPLY_TIMEOUT_100NS (-200000000ll) /* 20 s */

/* The broker writes this before the first instruction runs. */
typedef struct EARLY_CTL {
    unsigned long long magic;
    unsigned long long block;    /* InitBlock in the child */
    unsigned long long self;     /* module base */
    unsigned long long ready;    /* channel attached */
    unsigned long long dead;     /* latched: pass everything through */
    unsigned long long lock;
    unsigned long long req;
    unsigned long long orig[4];  /* callable stub copies */
    unsigned long long hooks[4]; /* patched stub targets (relocated at map) */
    unsigned long long stubs[4]; /* ntdll stub addresses */
    unsigned char orig_bytes[4][32];
    unsigned long long view;
    unsigned long long ev_in, ev_out, broker, section;
    unsigned long long log;         /* the hook's trace handle, for death notices */
    unsigned long long dead_logged;
    unsigned long long rsvd[2];
    unsigned char tx[HEADER_LEN + 4 + MAX_PAYLOAD];
    unsigned char rx[HEADER_LEN + 4 + MAX_PAYLOAD];
} EARLY_CTL;

typedef struct UNICODE_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_;

typedef struct OBJECT_ATTRIBUTES_ {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef struct IO_STATUS_BLOCK_ {
    NTSTATUS Status;
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef struct INIT_BLOCK_ {
    unsigned long long section, ev_in, ev_out, rules, broker;
    unsigned long long std_in, std_out, std_err, flags;
} INIT_BLOCK_;

typedef struct LARGE_INTEGER_ {
    long long QuadPart;
} LARGE_INTEGER_;

NTSTATUS NTAPI NtMapViewOfSection(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, void *, SIZE_T *, ULONG,
                                  ULONG, ULONG);
NTSTATUS NTAPI NtWaitForSingleObject(HANDLE, BOOLEAN, LARGE_INTEGER_ *);
NTSTATUS NTAPI NtWaitForMultipleObjects(ULONG, HANDLE *, ULONG, BOOLEAN, LARGE_INTEGER_ *);
NTSTATUS NTAPI NtWriteFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, LARGE_INTEGER_ *,
                           ULONG *);
NTSTATUS NTAPI NtSetEvent(HANDLE, ULONG *);
NTSTATUS NTAPI NtClose(HANDLE);

#pragma function(memcpy, memset)
void *memcpy(void *d, const void *s, SIZE_T n)
{
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    while (n--)
        *a++ = *b++;
    return d;
}
void *memset(void *d, int c, SIZE_T n)
{
    unsigned char *a = (unsigned char *)d;
    while (n--)
        *a++ = (unsigned char)c;
    return d;
}

static void wr16(void *p, unsigned short v) { memcpy(p, &v, 2); }
static void wr32(void *p, unsigned long v) { memcpy(p, &v, 4); }
static void wr64(void *p, unsigned long long v) { memcpy(p, &v, 8); }
static unsigned long long rd64(const void *p)
{
    unsigned long long v;
    memcpy(&v, p, 8);
    return v;
}

static void lock(EARLY_CTL *c)
{
    while (_InterlockedCompareExchange64((volatile long long *)&c->lock, 1, 0) != 0)
        _mm_pause();
}
static void unlock(EARLY_CTL *c) { _InterlockedExchange64((volatile long long *)&c->lock, 0); }

/* Map the channel once. Fails closed: `dead` then makes every hook a stub pass. */
/* One line into the hook's trace, once: the hook client logs the same text when
 * its own relay notices a dead broker, but after arming these six calls never
 * reach it. */
static void note_dead_once(EARLY_CTL *c)
{
    if (!c->log || c->dead_logged)
        return;
    c->dead_logged = 1;
    char line[] = "broker dead (early)\n";
    IO_STATUS_BLOCK_ iosb;
    NtWriteFile((HANDLE)(ULONG_PTR)c->log, 0, 0, 0, &iosb, line, sizeof(line) - 1, 0, 0);
}

/* The broker process died. A blocked relay must notice that, not sit out the
 * full reply timeout: the worker then falls through to its own token. */
static int broker_dead(EARLY_CTL *c)
{
    if (!c->broker)
        return 0;
    LARGE_INTEGER_ z;
    z.QuadPart = 0;
    return NtWaitForSingleObject((HANDLE)(ULONG_PTR)c->broker, 0, &z) == STATUS_SUCCESS;
}

/* 1 = reply may be available, 2 = broker died (caller drains once), 0 = none.
 * Polls at 100 ms instead of trusting a single wake: the event is shared with
 * the hook client, and a signal can be consumed by the other waiter. A lost
 * wake then costs one poll, not the whole 20 s deadline. */
static int wait_reply(EARLY_CTL *c)
{
    /* 1 ms per wait: the event is shared with the hook client, so a stolen wake
     * must cost little. The dead peer is checked every 50 waits (it is a wait). */
    for (int i = 0; i < 20000; i++) {
        LARGE_INTEGER_ to;
        to.QuadPart = -10000; /* 1 ms */
        NTSTATUS w = NtWaitForSingleObject((HANDLE)(ULONG_PTR)c->ev_in, 0, &to);
        if (w == STATUS_SUCCESS)
            return 1;
        if (w != STATUS_TIMEOUT)
            break;
        if ((i % 50) == 0 && broker_dead(c)) {
            note_dead_once(c);
            return 2;
        }
    }
    note_dead_once(c);
    c->dead = 1;
    return 0;
}

static int ensure(EARLY_CTL *c)
{
    if (c->ready)
        return 1;
    if (c->dead || c->block == 0)
        return 0;
    INIT_BLOCK_ *ib = (INIT_BLOCK_ *)(ULONG_PTR)c->block;
    ULONG_PTR size = (ULONG_PTR)(B2W_OFF + SLOTS * SLOT);
    PVOID view = 0;
    NTSTATUS st = NtMapViewOfSection((HANDLE)(ULONG_PTR)ib->section, CURRENT_PROCESS, &view, 0, 0, 0, &size,
                                     VIEW_SHARE, 0, PAGE_READWRITE);
    if (!NT_SUCCESS(st) || view == 0 || *(volatile unsigned long *)view != TRANSPORT_MAGIC) {
        c->dead = 1;
        return 0;
    }
    c->view = (unsigned long long)(ULONG_PTR)view;
    c->ev_in = ib->ev_in;
    c->ev_out = ib->ev_out;
    c->broker = ib->broker;
    c->section = ib->section;
    c->ready = 1;
    return 1;
}

/* Build one ObjectOpen frame in `tx` and return its total length. */
static unsigned long build_open(EARLY_CTL *c, unsigned long kind, unsigned long access,
                                const OBJECT_ATTRIBUTES_ *oa, unsigned long query,
                                unsigned long long allocation, unsigned long file_attributes,
                                unsigned long share, unsigned long disposition, unsigned long options,
                                unsigned long arg1, unsigned long arg2, unsigned long long arg3,
                                unsigned long long aux)
{
    unsigned char *b = c->tx;
    /* High half of the id space: the hook's counter starts at 1 too, and a late
     * early reply must not be taken for a Hello/Armed reply. */
    unsigned long long id = (1ull << 62) | ++c->req;
    unsigned long name_units = 0;
    const WCHAR *name = 0;

    wr32(b + 0, MAGIC);
    wr16(b + 4, VERSION);
    wr16(b + 6, KIND_OBJECT_OPEN);
    wr64(b + 8, 0); /* session: pre-handshake frames carry 0 */
    wr64(b + 16, id);

    unsigned char *p = b + HEADER_LEN + 4;
    wr32(p, kind);
    wr32(p + 4, access);
    wr32(p + 8, oa ? oa->Attributes : 0);
    p += 12;
    if (oa && oa->ObjectName && oa->ObjectName->Buffer && oa->ObjectName->Length) {
        name = oa->ObjectName->Buffer;
        name_units = oa->ObjectName->Length / 2;
        if (name_units > NAME_CAP / 2)
            name_units = NAME_CAP / 2;
    }
    wr32(p, name_units);
    p += 4;
    if (name_units) {
        memcpy(p, name, name_units * 2);
        p += name_units * 2;
    }
    wr64(p, oa ? (unsigned long long)(ULONG_PTR)oa->RootDirectory : 0);
    p += 8;
    wr64(p, allocation);
    p += 8;
    wr32(p, file_attributes);
    wr32(p + 4, share);
    wr32(p + 8, disposition);
    wr32(p + 12, options);
    wr32(p + 16, 0); /* title_index */
    wr32(p + 20, arg1);
    wr32(p + 24, arg2);
    p += 28;
    wr64(p, arg3);
    p += 8;
    wr64(p, aux);
    p += 8;
    wr32(p, 0); /* empty class string */
    p += 4;
    wr32(p, query);
    p += 4;

    unsigned long total = (unsigned long)(p - b);
    wr32(b + HEADER_LEN, total - HEADER_LEN - 4);
    return total;
}

/* Publish `len` bytes of `tx`, wait for the reply, return its payload length.
 * 0 means no usable reply; the caller falls through. */
static unsigned long round_trip_locked(EARLY_CTL *c, unsigned long len)
{
    unsigned char *view = (unsigned char *)(ULONG_PTR)c->view;
    unsigned long long head, tail;
    unsigned long spins = 0;
    for (;;) {
        head = *(volatile unsigned long long *)(view + W2B_HEAD);
        tail = *(volatile unsigned long long *)(view + W2B_TAIL);
        if (head - tail < SLOTS)
            break;
        if (++spins > 2000000 || (spins & 0xFFF) == 0 && broker_dead(c)) {
            note_dead_once(c);
            c->dead = 1;
            return 0;
        }
        _mm_pause();
    }
    unsigned char *slot = view + W2B_OFF + (unsigned long)(head % SLOTS) * SLOT;
    wr32(slot, len);
    memcpy(slot + 4, c->tx, len);
    *(volatile unsigned long long *)(view + W2B_HEAD) = head + 1;
    NtSetEvent((HANDLE)(ULONG_PTR)c->ev_out, 0);

    /* Wait until a reply is actually published. The reader may never be ahead of
     * the writer; if it is, a stale/racing tail is put back to the writer's head
     * (the next reply lands there), otherwise every slot read would be an empty
     * one and `tail` would run away forever. */
    int drained = 0;
    unsigned long skipped = 0;
    unsigned long long my_id = (1ull << 62) | c->req;
    for (;;) {
        for (;;) {
            head = *(volatile unsigned long long *)(view + B2W_HEAD);
            tail = *(volatile unsigned long long *)(view + B2W_TAIL);
            if (tail != head) {
                if (head - tail > SLOTS) {
                    *(volatile unsigned long long *)(view + B2W_TAIL) = head;
                    tail = head;
                } else {
                    break;
                }
            }
            int w = wait_reply(c);
            if (w == 0)
                return 0;
            if (w == 2) {
                if (drained) {
                    note_dead_once(c);
                    c->dead = 1;
                    return 0;
                }
                drained = 1;
            }
        }
        /* One outstanding request, so the next slot is ours. */
        unsigned char *in = view + B2W_OFF + (unsigned long)(tail % SLOTS) * SLOT;
        unsigned long in_len = *(volatile unsigned long *)in;
        if (in_len < HEADER_LEN + 4 || in_len > SLOT - 4) {
            c->dead = 1;
            return 0;
        }
        memcpy(c->rx, in + 4, in_len);
        *(volatile unsigned long long *)(view + B2W_TAIL) = tail + 1;

        if (*(volatile unsigned long *)c->rx != MAGIC)
            { c->dead = 1; return 0; }
        unsigned long plen = *(unsigned long *)(c->rx + HEADER_LEN);
        if (plen > in_len - HEADER_LEN - 4 || plen > MAX_PAYLOAD) {
            c->dead = 1;
            return 0;
        }
        if (rd64(c->rx + 16) != my_id) {
            /* A foreign (hook) reply, or a late one from an earlier request: drop
             * it and keep waiting. */
            if (++skipped > 8) {
                c->dead = 1;
                return 0;
            }
            drained = 0;
            continue;
        }
        return plen;
    }
}

/* The channel lock covers frame build, publish, wait and the reply decode: the
 * hook client publishes on the same ring, and a build that starts outside the
 * lock could overwrite a frame that is already published (Hello). */
static void chan_lock(EARLY_CTL *c)
{
    volatile unsigned long *pl = (volatile unsigned long *)(ULONG_PTR)(c->view + CHAN_LOCK);
    while (_InterlockedCompareExchange(pl, 1, 0) != 0)
        _mm_pause();
}
static void chan_unlock(EARLY_CTL *c)
{
    _InterlockedExchange((volatile unsigned long *)(ULONG_PTR)(c->view + CHAN_LOCK), 0);
}

typedef NTSTATUS(NTAPI *P_OPEN)(HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, ULONG, ULONG);
typedef NTSTATUS(NTAPI *P_CREATE)(HANDLE *, ULONG, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, long long *,
                                  ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI *P_QUERY)(OBJECT_ATTRIBUTES_ *, PVOID);

/* Turn a reply into an open answer. */
static NTSTATUS answer_open(EARLY_CTL *c, unsigned long plen, HANDLE *out, IO_STATUS_BLOCK_ *iosb,
                            NTSTATUS fallback)
{
    if (plen < 4 + 4 + 8 + 8 + 4)
        return fallback;
    unsigned long action = *(unsigned long *)(c->rx + HEADER_LEN + 4 + 4);
    if (action == ACT_PASS)
        return fallback;
    NTSTATUS st = (NTSTATUS)*(unsigned long *)(c->rx + HEADER_LEN + 4);
    /* The broker could not open a path it allowed (device-shaped names, unusual
     * rooted objects): the caller's own token may still resolve it. A deny is
     * definitive and is returned as-is. */
    if (action != ACT_DENY && st < 0)
        return fallback;
    unsigned long long handle = rd64(c->rx + HEADER_LEN + 4 + 8);
    unsigned long long info = rd64(c->rx + HEADER_LEN + 4 + 16);
    unsigned long dlen = *(unsigned long *)(c->rx + HEADER_LEN + 4 + 24);
    (void)dlen;
    if (out)
        *out = (HANDLE)(ULONG_PTR)handle;
    if (iosb) {
        iosb->Status = st;
        iosb->Information = (ULONG_PTR)info;
    }
    return st;
}

/* Turn a reply into an attribute-query answer (fixed-size buffer). */
static NTSTATUS answer_query(EARLY_CTL *c, unsigned long plen, PVOID out, unsigned long expect,
                             NTSTATUS fallback)
{
    if (plen < 4 + 4 + 8 + 8 + 4)
        return fallback;
    unsigned long action = *(unsigned long *)(c->rx + HEADER_LEN + 4 + 4);
    if (action == ACT_PASS)
        return fallback;
    NTSTATUS st = (NTSTATUS)*(unsigned long *)(c->rx + HEADER_LEN + 4);
    unsigned long dlen = *(unsigned long *)(c->rx + HEADER_LEN + 4 + 24);
    if (!NT_SUCCESS(st))
        return fallback;
    if (dlen != expect || plen < 4 + 4 + 8 + 8 + 4 + dlen)
        return fallback;
    memcpy(out, c->rx + HEADER_LEN + 4 + 28, dlen);
    return st;
}

static NTSTATUS hook_open(EARLY_CTL *c, HANDLE *out, ULONG access, OBJECT_ATTRIBUTES_ *oa,
                          IO_STATUS_BLOCK_ *iosb, ULONG share, ULONG options)
{
    P_OPEN orig = (P_OPEN)(ULONG_PTR)c->orig[1];
    if (!oa || !out)
        return orig(out, access, oa, iosb, share, options);
    lock(c);
    NTSTATUS st;
    if (!ensure(c) || c->dead) {
        unlock(c);
        return orig(out, access, oa, iosb, share, options);
    }
    chan_lock(c);
    unsigned long len = build_open(c, OPEN_FILE, access, oa, 0, 0, 0, share, 1 /*FILE_OPEN*/, options,
                                   0, 0, 0, 0);
    unsigned long plen = round_trip_locked(c, len);
    if (!plen) {
        chan_unlock(c);
        unlock(c);
        return orig(out, access, oa, iosb, share, options);
    }
    st = answer_open(c, plen, out, iosb, (NTSTATUS)0x7fffffff);
    chan_unlock(c);
    unlock(c);
    if (st == (NTSTATUS)0x7fffffff)
        return orig(out, access, oa, iosb, share, options);
    return st;
}

static NTSTATUS hook_create(EARLY_CTL *c, HANDLE *out, ULONG access, OBJECT_ATTRIBUTES_ *oa,
                            IO_STATUS_BLOCK_ *iosb, long long *allocation, ULONG file_attributes,
                            ULONG share, ULONG disposition, ULONG options, PVOID ea, ULONG ea_length)
{
    P_CREATE orig = (P_CREATE)(ULONG_PTR)c->orig[0];
    if (!oa || !out)
        return orig(out, access, oa, iosb, allocation, file_attributes, share, disposition, options, ea,
                    ea_length);
    unsigned long long alloc = allocation ? (unsigned long long)*allocation : 0;
    lock(c);
    NTSTATUS st;
    if (!ensure(c) || c->dead) {
        unlock(c);
        return orig(out, access, oa, iosb, allocation, file_attributes, share, disposition, options, ea,
                    ea_length);
    }
    chan_lock(c);
    unsigned long len = build_open(c, OPEN_FILE, access, oa, 0, alloc, file_attributes, share,
                                   disposition, options, 0, 0, 0, 0);
    unsigned long plen = round_trip_locked(c, len);
    if (!plen) {
        chan_unlock(c);
        unlock(c);
        return orig(out, access, oa, iosb, allocation, file_attributes, share, disposition, options, ea,
                    ea_length);
    }
    st = answer_open(c, plen, out, iosb, (NTSTATUS)0x7fffffff);
    chan_unlock(c);
    unlock(c);
    if (st == (NTSTATUS)0x7fffffff)
        return orig(out, access, oa, iosb, allocation, file_attributes, share, disposition, options, ea,
                    ea_length);
    return st;
}

static NTSTATUS hook_query(EARLY_CTL *c, unsigned long idx, unsigned long query, OBJECT_ATTRIBUTES_ *oa,
                           PVOID out, unsigned long expect)
{
    P_QUERY orig = (P_QUERY)(ULONG_PTR)c->orig[idx];
    if (!oa || !out)
        return orig(oa, out);
    /* Try in-process first. A query is what the loader runs against files it has
     * just mapped; asking the broker to open them again can wait on an image
     * oplock whose owner (this very thread's process) is blocked on us. The token
     * decides first, and only an access the lowbox could not get is brokered. */
    NTSTATUS st = orig(oa, out);
    if (st != STATUS_ACCESS_DENIED)
        return st;
    lock(c);
    if (!ensure(c) || c->dead) {
        unlock(c);
        return orig(oa, out);
    }
    chan_lock(c);
    unsigned long len = build_open(c, OPEN_FILE, 0, oa, query, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    unsigned long plen = round_trip_locked(c, len);
    if (!plen) {
        chan_unlock(c);
        unlock(c);
        return orig(oa, out);
    }
    st = answer_query(c, plen, out, expect, (NTSTATUS)0x7fffffff);
    chan_unlock(c);
    unlock(c);
    if (st == (NTSTATUS)0x7fffffff)
        return orig(oa, out);
    return st;
}

NTSTATUS NTAPI SbxNtCreateFile(HANDLE *out, ULONG access, OBJECT_ATTRIBUTES_ *oa,
                               IO_STATUS_BLOCK_ *iosb, long long *allocation, ULONG file_attributes,
                               ULONG share, ULONG disposition, ULONG options, PVOID ea, ULONG ea_length);
NTSTATUS NTAPI SbxNtOpenFile(HANDLE *out, ULONG access, OBJECT_ATTRIBUTES_ *oa, IO_STATUS_BLOCK_ *iosb,
                             ULONG share, ULONG options);
NTSTATUS NTAPI SbxNtQueryAttributesFile(OBJECT_ATTRIBUTES_ *oa, PVOID out);
NTSTATUS NTAPI SbxNtQueryFullAttributesFile(OBJECT_ATTRIBUTES_ *oa, PVOID out);

__declspec(dllexport) EARLY_CTL SbxEarlyCtl;

__declspec(dllexport) void NTAPI SbxEarlyLog(HANDLE h)
{
    SbxEarlyCtl.log = (ULONG_PTR)h;
}

__declspec(dllexport) EARLY_CTL SbxEarlyCtl = {
    CTL_MAGIC, 0, 0, 0, 0, 0, 0,
    {0, 0, 0, 0},
    {(unsigned long long)(ULONG_PTR)&SbxNtCreateFile, (unsigned long long)(ULONG_PTR)&SbxNtOpenFile,
     (unsigned long long)(ULONG_PTR)&SbxNtQueryAttributesFile,
     (unsigned long long)(ULONG_PTR)&SbxNtQueryFullAttributesFile},
    {0, 0, 0, 0},
};

NTSTATUS NTAPI SbxNtCreateFile(HANDLE *out, ULONG access, OBJECT_ATTRIBUTES_ *oa,
                               IO_STATUS_BLOCK_ *iosb, long long *allocation, ULONG file_attributes,
                               ULONG share, ULONG disposition, ULONG options, PVOID ea, ULONG ea_length)
{
    return hook_create(&SbxEarlyCtl, out, access, oa, iosb, allocation, file_attributes, share, disposition,
                       options, ea, ea_length);
}

NTSTATUS NTAPI SbxNtOpenFile(HANDLE *out, ULONG access, OBJECT_ATTRIBUTES_ *oa, IO_STATUS_BLOCK_ *iosb,
                             ULONG share, ULONG options)
{
    return hook_open(&SbxEarlyCtl, out, access, oa, iosb, share, options);
}

NTSTATUS NTAPI SbxNtQueryAttributesFile(OBJECT_ATTRIBUTES_ *oa, PVOID out)
{
    return hook_query(&SbxEarlyCtl, 2, 1, oa, out, FILE_BASIC_INFO_SIZE);
}

NTSTATUS NTAPI SbxNtQueryFullAttributesFile(OBJECT_ATTRIBUTES_ *oa, PVOID out)
{
    return hook_query(&SbxEarlyCtl, 3, 2, oa, out, FILE_NETWORK_OPEN_INFO_SIZE);
}

/* The loader never calls this (the broker maps sections itself), so the entry
 * only has to exist for the linker. */
__declspec(dllexport) int DllMain(HANDLE module, ULONG reason, PVOID reserved)
{
    (void)module, (void)reason, (void)reserved;
    return 1;
}
