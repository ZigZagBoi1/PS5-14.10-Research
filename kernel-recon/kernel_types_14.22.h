/*
 * kernel_types_14.22.h
 *
 * PS5 kernel (FreeBSD 11 based) recovered struct layouts, consolidated for
 * bug-hunting and kernel R/W development.
 *
 * ==========================================================================
 * SCOPE AND FIRMWARE
 * ==========================================================================
 * All layouts below are the 14.22 layout, recovered from static analysis of
 * the 14.22 kernel ELF (26,424-function map, 8,319 named, 1,654 decompiled C
 * files). The 14.00 kernel is STILL ENCRYPTED (entropy 8.0, no ELF), so NO
 * native 14.00 decompilation exists. Everything here is assumed identical on
 * 14.00 because the base is FreeBSD 11 plus Sony additions, but this is
 * UNVERIFIED on 14.00: there is no measured 14.00 binary to diff against.
 * Any 14.00 offset is a CARRYOVER from 14.22 plus live-console anchors.
 *
 * ==========================================================================
 * EVIDENCE GRADES (per struct, tagged in each block's banner)
 * ==========================================================================
 *   [M] measured on a retail console (committed live-console fact)
 *   [R] reported / external (standard FreeBSD layout or outside source)
 *   [I] inferred from static analysis / decompilation of the 14.22 ELF
 *
 * Struct layouts recovered only from 14.22 decompilation are graded [I].
 * Where a single field inside an [I] struct is itself only inferred (not
 * directly pinned by a decompiled access), the inline comment says so.
 *
 * ==========================================================================
 * SOURCE FILES (every hex offset below cites one of these inline)
 * ==========================================================================
 *   verified_offsets_14.22.md   = findings/kernel/verified_offsets_14.22.md
 *   jailbreak_endgame.md        = findings/kernel/jailbreak_endgame.md
 *   ipmi_h5_exploitation_plan.md= findings/kernel/ipmi_h5_exploitation_plan.md
 *   sysctl_oid_krw_technique.md = findings/kernel/sysctl_oid_krw_technique.md
 *   STATUS.md / ALL_PROBES.md   = findings/state/STATUS.md, findings/ALL_PROBES.md
 *
 * 14.22 ELF load geometry (from task brief, cross-check against VAs below):
 *   first PT_LOAD vaddr (.text) = 0xffffffff80210000, size 0xce0000
 *   .data segment               = 0xffffffff80ef0000
 * The global VAs in KRW_ADDRS below are UNSLID 14.22 virtual addresses from
 * the static image; on a live 14.00 console the kernel base was observed at
 * a different (slid) value, see KBASE_14_00 in KRW_ADDRS.
 * ==========================================================================
 */

#ifndef KERNEL_TYPES_14_22_H
#define KERNEL_TYPES_14_22_H

#include <stdint.h>

/* 64-bit kernel; a kernel pointer is 8 bytes. Use uint64_t for pointer-valued
 * fields so the struct keeps its exact byte layout regardless of host model. */
typedef uint64_t kptr_t;   /* kernel virtual address */

/* -------------------------------------------------------------------------- */
/* struct ucred  -  GRADE [I]  (14.22 decomp; some fields further inferred)   */
/*                                                                            */
/* Credential object. One per process at proc+0x40 (p_ucred); each thread     */
/* caches a pointer at thread+0x140 (td_ucred).                               */
/* Source: verified_offsets_14.22.md (ucred table), jailbreak_endgame.md §1.  */
/* Total size 0x168 from sys_setuid.c:20 malloc(0x168) (verified_offsets).    */
/* -------------------------------------------------------------------------- */
struct ucred {
    /* 0x000 */ uint32_t cr_ref;        /* +0x00 ref count. jailbreak_endgame.md §1 (malloc 0x168) */
    /* 0x004 */ uint32_t cr_uid;        /* +0x04 effective uid. verified_offsets_14.22.md (INFERRED: sits just before cr_ruid in FreeBSD layout) */
    /* 0x008 */ uint32_t cr_ruid;       /* +0x08 real uid. verified_offsets_14.22.md (sys_getuid.c:7 returns *(ucred+8)) */
    /* 0x00c */ uint32_t cr_svuid;      /* +0x0c saved uid. jailbreak_endgame.md §1 (sys_setuid pattern) */
    /* 0x010 */ uint32_t cr_ngroups;    /* +0x10 supplementary group count. verified_offsets_14.22.md (p_cansee.c:26) */
    /* 0x014 */ uint32_t _pad_14;       /* padding to 8-byte align cr_rgid */
    /* 0x018 */ uint32_t cr_rgid;       /* +0x18 real gid. jailbreak_endgame.md §1 (FreeBSD layout) */
    /* 0x01c */ uint8_t  _pad_1c[0x30 - 0x1c];
    /* 0x030 */ kptr_t   cr_prison;     /* +0x30 jail pointer; == &prison0 means unjailed. verified_offsets_14.22.md (jailed.c:7) */
    /* 0x038 */ uint8_t  _pad_38[0x58 - 0x38];
    /* 0x058 */ uint64_t cr_sceAuthId;  /* +0x58 Sony auth id (e.g. 0x4800000000000010). verified_offsets_14.22.md (cred_475510.c:7) */
    /* 0x060 */ uint64_t cr_sceCaps[2]; /* +0x60 cr_sceCaps[0], +0x68 cr_sceCaps[1]. verified_offsets_14.22.md (INFERRED from PS5 ucred layout; bit 62 of [0] is the system-cap gate) */
    /* 0x070 */ uint8_t  _pad_70[0x80 - 0x70];
    /* 0x080 */ uint64_t cr_sceAttr;    /* +0x80 Sony attribute qword (bits 24,25 privilege). verified_offsets_14.22.md (cred_811f80.c:9). NOTE: cr_sceAttr byte at +0x83 (bit 0) is the separate check in cred_811f80.c:17 -> ((uint8_t*)&cr_sceAttr)[3] */
    /* 0x088 */ uint8_t  _pad_88[0x118 - 0x88];
    /* 0x118 */ kptr_t   cr_groups;     /* +0x118 ptr to group array. verified_offsets_14.22.md (p_cansee.c:27) */
    /* 0x120 */ uint8_t  _pad_120[0x168 - 0x120];
};                                      /* sizeof == 0x168. verified_offsets_14.22.md (sys_setuid.c:20) */

/* -------------------------------------------------------------------------- */
/* struct proc  -  GRADE [I]  (14.22 decomp)                                  */
/*                                                                            */
/* Process object. Reached from the pidhash table (see KRW_ADDRS) by walking  */
/* p_hash_next (+0xc0) and matching p_pid (+0xbc).                            */
/* Source: verified_offsets_14.22.md (proc tables).                           */
/* -------------------------------------------------------------------------- */
struct proc {
    /* 0x000 */ uint8_t  _pad_00[0x40 - 0x00];
    /* 0x040 */ kptr_t   p_ucred;       /* +0x40 ucred pointer. verified_offsets_14.22.md (sys_setuid.c:63) */
    /* 0x048 */ kptr_t   p_fd;          /* +0x48 filedesc pointer. verified_offsets_14.22.md (set_rootvnode.c:48) */
    /* 0x050 */ uint8_t  _pad_50[0xb8 - 0x50];
    /* 0x0b8 */ int32_t  p_state;       /* +0xb8 0 == zombie. verified_offsets_14.22.md (pfind.c:24) */
    /* 0x0bc */ int32_t  p_pid;         /* +0xbc process id. verified_offsets_14.22.md (pfind.c:18) */
    /* 0x0c0 */ kptr_t   p_hash_next;   /* +0xc0 pidhash chain / list link. verified_offsets_14.22.md (pfind.c:27) */
    /* 0x0c8 */ uint8_t  _pad_c8[0xe0 - 0xc8];
    /* 0x0e0 */ kptr_t   p_pptr;        /* +0xe0 parent proc. verified_offsets_14.22.md (sys_getppid) */
    /* 0x0e8 */ uint8_t  _pad_e8[0x148 - 0xe8];
    /* 0x148 */ uint8_t  p_mtx[0x8];    /* +0x148 proc mutex. verified_offsets_14.22.md (pfind.c:19) */
    /* 0x150 */ uint8_t  _pad_150[0x20c - 0x150];
    /* 0x20c */ uint32_t p_cred_generation; /* +0x20c incremented on cred change. verified_offsets_14.22.md (sys_setuid.c:64) */
};

/* -------------------------------------------------------------------------- */
/* struct thread  -  GRADE [I]  (14.22 decomp)                                */
/* Source: verified_offsets_14.22.md (thread tables).                         */
/* -------------------------------------------------------------------------- */
struct thread {
    /* 0x000 */ uint8_t  _pad_00[0x08 - 0x00];
    /* 0x008 */ kptr_t   td_proc;       /* +0x08 owning proc. verified_offsets_14.22.md (sys_setuid.c:15) */
    /* 0x010 */ uint8_t  _pad_10[0x140 - 0x10];
    /* 0x140 */ kptr_t   td_ucred;      /* +0x140 cached ucred pointer. verified_offsets_14.22.md (sys_getuid.c:7) */
    /* 0x148 */ uint8_t  _pad_148[0x408 - 0x148];
    /* 0x408 */ uint64_t td_retval0;    /* +0x408 syscall return value[0]. verified_offsets_14.22.md (sys_getuid.c:7) */
};

/* -------------------------------------------------------------------------- */
/* struct filedesc  -  GRADE [I]  (14.22 decomp)                              */
/*                                                                            */
/* Reached from proc+0x48 (p_fd). The rootvnode escape writes both the root   */
/* and current directory vnodes to the global rootvnode.                      */
/*                                                                            */
/* FIELD-LABEL DISCREPANCY (both values are cited, exploit is unaffected):    */
/*   jailbreak_endgame.md §4: fd+0x08 = fd_rdir, fd+0x10 = fd_cdir            */
/*   verified_offsets_14.22.md: fd+0x08 = fd_cdir, fd+0x10 = fd_rdir          */
/* The two docs swap the names of +0x08 and +0x10. Since the jailbreak sets   */
/* BOTH to rootvnode, the ambiguity does not change the write. Field names    */
/* below follow jailbreak_endgame.md (the task's labeling).                   */
/* -------------------------------------------------------------------------- */
struct filedesc {
    /* 0x000 */ uint8_t  _pad_00[0x08 - 0x00];
    /* 0x008 */ kptr_t   fd_rdir;       /* +0x08 root dir vnode. jailbreak_endgame.md §4 (verified_offsets_14.22.md labels this fd_cdir) */
    /* 0x010 */ kptr_t   fd_cdir;       /* +0x10 current dir vnode. jailbreak_endgame.md §4 (verified_offsets_14.22.md labels this fd_rdir) */
    /* 0x018 */ uint8_t  _pad_18[0x40 - 0x18];
    /* 0x040 */ uint8_t  fd_mtx[0x8];   /* +0x40 filedesc mutex. verified_offsets_14.22.md (set_rootvnode.c:48) */
};

/* -------------------------------------------------------------------------- */
/* struct sysctl_oid  -  GRADE [I]  (14.22 decomp, matches FreeBSD/Relapse)   */
/*                                                                            */
/* Target of the sysctl OID kind-flip kernel R/W technique: flip oid_kind     */
/* (+0x14) high byte 0x80 -> 0x70 to make a read-only OID writable, then      */
/* redirect oid_arg1 (+0x18) at a target address and read/write 4 bytes via   */
/* sysctl.                                                                     */
/* Source: sysctl_oid_krw_technique.md (struct layout, lines 48-60).          */
/* -------------------------------------------------------------------------- */
struct sysctl_oid {
    /* 0x000 */ kptr_t   oid_parent;    /* +0x00 list entry. sysctl_oid_krw_technique.md */
    /* 0x008 */ kptr_t   oid_link;      /* +0x08 list. sysctl_oid_krw_technique.md */
    /* 0x010 */ int32_t  oid_number;    /* +0x10 oid number. sysctl_oid_krw_technique.md */
    /* 0x014 */ uint32_t oid_kind;      /* +0x14 permission/kind bits (e.g. 0x80048002 read-only). KIND-FLIP TARGET. sysctl_oid_krw_technique.md */
    /* 0x018 */ kptr_t   oid_arg1;      /* +0x18 arg1 ptr to backing storage. REDIRECT TARGET. sysctl_oid_krw_technique.md */
    /* 0x020 */ int32_t  oid_arg2;      /* +0x20 arg2. sysctl_oid_krw_technique.md */
    /* 0x024 */ uint32_t _pad_24;       /* padding to 8-byte align oid_name */
    /* 0x028 */ kptr_t   oid_name;      /* +0x28 name string ptr (base = name_ptr - 0x28). sysctl_oid_krw_technique.md */
    /* 0x030 */ kptr_t   oid_handler;   /* +0x30 handler fn (sysctl_handle_int). sysctl_oid_krw_technique.md */
    /* 0x038 */ kptr_t   oid_fmt;       /* +0x38 format string ptr. sysctl_oid_krw_technique.md */
    /* 0x040 */ kptr_t   oid_descr;     /* +0x40 description string ptr. sysctl_oid_krw_technique.md */
};

/* -------------------------------------------------------------------------- */
/* struct ipmi_connect_request  -  GRADE [I]  (14.22 decomp)                  */
/*                                                                            */
/* The IPMI H5 double-free / stale-pointer target. Allocated from the UMA     */
/* zone at 0xffffffff8277e228 (see IPMI_CONNECTREQUEST_ZONE) with M_WAITOK|   */
/* M_ZERO (flag 0x102). Approximate size 0x1C8.                               */
/* Source: verified_offsets_14.22.md (ConnectRequest table),                  */
/*         ipmi_h5_exploitation_plan.md §2.                                   */
/*                                                                            */
/* NOTE on +0x68: verified_offsets_14.22.md records that +0x68 is NOT a       */
/* separate allocation; it is *(client+0x28), the client's own connection-    */
/* state pointer. Treat it as a connection-block pointer for the type-        */
/* confusion model, but it cannot be freed/reclaimed independently.           */
/* -------------------------------------------------------------------------- */
struct ipmi_connect_request {
    /* 0x000 */ kptr_t   next;          /* +0x00 global list next. verified_offsets_14.22.md (conn_remove) */
    /* 0x008 */ kptr_t   prev;          /* +0x08 global list prev. verified_offsets_14.22.md (conn_remove) */
    /* 0x010 */ uint32_t gen;           /* +0x10 flags/gen, init 0xFFFFFFFF. verified_offsets_14.22.md (conn_alloc:57) */
    /* 0x014 */ uint8_t  flags;         /* +0x14 bit 0 linked, bits 8-9 (0x500) answered. verified_offsets_14.22.md (conn_remove:127) */
    /* 0x015 */ uint8_t  flags2;        /* +0x15 bit 2 cred flag. verified_offsets_14.22.md (conn_remove:281) */
    /* 0x016 */ uint8_t  cred_flags;    /* +0x16 credential flag bits. verified_offsets_14.22.md (conn_alloc:61) */
    /* 0x017 */ uint8_t  _pad_17;
    /* 0x018 */ uint32_t client_pid;    /* +0x18 client PID. verified_offsets_14.22.md (conn_alloc:67) */
    /* 0x01c */ uint32_t client_owner;  /* +0x1c client owner. verified_offsets_14.22.md (conn_alloc:68) */
    /* 0x020 */ uint32_t thread_pid;    /* +0x20 thread PID. verified_offsets_14.22.md (conn_alloc:69) */
    /* 0x024 */ uint32_t proc_pid;      /* +0x24 proc PID. verified_offsets_14.22.md (conn_alloc:70) */
    /* 0x028 */ uint8_t  client_name[0x20]; /* +0x28 client name copy. verified_offsets_14.22.md (conn_alloc:71) */
    /* 0x048 */ uint64_t minus_one_48;  /* +0x48 = 0xFFFFFFFFFFFFFFFF. verified_offsets_14.22.md (conn_alloc:72) */
    /* 0x04c */ uint32_t session_kid;   /* +0x4c session_kid / answer field, checked == -1. verified_offsets_14.22.md (conn_remove:125) */
    /* 0x050 */ uint64_t user_param;    /* +0x50 user param (timeout value). verified_offsets_14.22.md (conn_alloc:73) */
    /* 0x058 */ uint64_t zero_58;       /* +0x58 = 0. verified_offsets_14.22.md (conn_alloc:74) */
    /* 0x060 */ uint32_t result_code;   /* +0x60 result code init 0xFFFFFFFF. verified_offsets_14.22.md (conn_alloc:75) */
    /* 0x064 */ uint32_t _pad_64;
    /* 0x068 */ kptr_t   connection_block; /* +0x68 connection-block ptr = *(client+0x28). verified_offsets_14.22.md (conn_alloc:77) */
    /* 0x070 */ kptr_t   channel_buf_ctrl; /* +0x70 ChannelBufCtrl ptr (zone 0xffffffff8277e230). verified_offsets_14.22.md (conn_alloc:38) */
    /* 0x078 */ uint32_t proc_pid_copy; /* +0x78 proc PID copy. verified_offsets_14.22.md (conn_alloc:78) */
    /* 0x07c */ uint8_t  cb_fields[0x1c0 - 0x7c]; /* +0x80..+0x1b8 connection-block field copies. verified_offsets_14.22.md (conn_alloc:79-91) */
    /* 0x1c0 */ uint64_t zero_1c0;      /* +0x1c0 = 0. verified_offsets_14.22.md (conn_alloc:94) */
    /* 0x1c8 */                          /* approximate end; ipmi_h5_exploitation_plan.md §2 (size ~0x1C8) */
};

/* -------------------------------------------------------------------------- */
/* struct ipmi_connection_block  -  GRADE [I]  (14.22 decomp, partial)        */
/*                                                                            */
/* The object pointed to by client+0x28 and by ipmi_connect_request.          */
/* connection_block (+0x68). Large (likely 0x900+ bytes); only mapped fields  */
/* are declared.                                                              */
/* Source: verified_offsets_14.22.md (connection block table, from            */
/*         client+0x28 / destroyClient), ipmi_h5_exploitation_plan.md §6.     */
/* -------------------------------------------------------------------------- */
struct ipmi_connection_block {
    /* 0x000 */ uint8_t  sx_lock[0x20]; /* +0x00 sx_lock. verified_offsets_14.22.md (conn_alloc:76 sx_xlock) */
    /* 0x020 */ uint32_t state;         /* +0x20 state flags (top byte = state). verified_offsets_14.22.md (disconnect handler) */
    /* 0x024 */ uint8_t  _pad_24[0x38 - 0x24];
    /* 0x038 */ uint32_t server_kid;    /* +0x38 server kid. verified_offsets_14.22.md (destroyClient:62) */
    /* 0x03c */ uint32_t server_gen;    /* +0x3c server generation. verified_offsets_14.22.md (destroyClient:61) */
    /* 0x040 */ uint8_t  _pad_40[0x460 - 0x40];
    /* 0x460 */ kptr_t   session;       /* +0x460 session object pointer (dereferenced). verified_offsets_14.22.md (disconnect:248) */
    /* 0x468 */ uint8_t  _pad_468[0x470 - 0x468];
    /* 0x470 */ uint64_t session_params;/* +0x470 session params. verified_offsets_14.22.md (disconnect handler:198) */
};

/* -------------------------------------------------------------------------- */
/* struct kinfo_proc (selected fields)  -  GRADE [R]  (standard FreeBSD 11)   */
/*                                                                            */
/* Returned by the KERN_PROC sysctl and read by KRECON. These are the         */
/* standard FreeBSD 11 <sys/user.h> kinfo_proc offsets, NOT pinned by a PS5   */
/* decompiled access, so they are graded [R] (external/standard layout).      */
/* Source: STATUS.md / ALL_PROBES.md (KRECON KERN_PROC probe references the   */
/* FreeBSD r230171 kinfo_proc layout). Offset values per the task brief and   */
/* standard <sys/user.h>.                                                      */
/*                                                                            */
/* NOTE: an ALL_PROBES.md probe comment lists ki_paddr at +0x08 as an         */
/* "approximate" value; standard FreeBSD 11 <sys/user.h> places ki_paddr at   */
/* +0x10 (used here). On PS5 the kernel scrubs several pointer fields          */
/* (ki_paddr, ki_kstack, ki_tdaddr, ki_vmspace, ki_wchan) to zero for         */
/* unprivileged callers, per STATUS.md (sub_807ADEE0 QA gate returns 0).      */
/* Only field offsets are declared; full 1096-byte record not reproduced.     */
/* -------------------------------------------------------------------------- */
struct kinfo_proc_fields {
    /* 0x010 */ kptr_t   ki_paddr;      /* +0x10 struct proc* in kernel memory (scrubbed when unprivileged). task brief; std FreeBSD 11 <sys/user.h> */
    /* 0x030 */ kptr_t   ki_fd;         /* +0x30 filedesc pointer. task brief; std FreeBSD 11 <sys/user.h> */
    /* 0x388 */ kptr_t   ki_kstack;     /* +0x388 kernel stack (scrubbed when unprivileged). task brief; std FreeBSD 11 <sys/user.h> */
    /* 0x398 */ kptr_t   ki_tdaddr;     /* +0x398 thread address (scrubbed when unprivileged). task brief; std FreeBSD 11 <sys/user.h> */
};

/*
 * ==========================================================================
 * KERNEL ADDRESSES  (NOT struct types - reference globals and zones)
 * ==========================================================================
 * All values are quoted verbatim from the cited source file; none are
 * computed here. 14.22 globals are UNSLID static virtual addresses from the
 * 14.22 ELF image. The sysctl technique file also quotes several as RVAs
 * (offsets from the kernel base); those are kept separate below and are NOT
 * reconciled with the unslid VAs (the two source files express them in
 * different forms). The live 14.00 kernel base differs from the 14.22 static
 * base: see KBASE_14_00.
 * ==========================================================================
 */

/* --- 14.22 unslid global VAs  -  GRADE [I] (verified_offsets_14.22.md) --- */
#define PRISON0_VA_1422          0xffffffff82e36fe0ULL  /* prison0 (root jail). verified_offsets_14.22.md */
#define ROOTVNODE_VA_1422        0xffffffff8404b510ULL  /* rootvnode. verified_offsets_14.22.md */
#define PIDHASHTBL_VA_1422       0xffffffff837c9e38ULL  /* pidhashtbl. verified_offsets_14.22.md (pfind.c:14) */
#define PIDHASHMASK_VA_1422      0xffffffff837c9e30ULL  /* pidhash_mask. verified_offsets_14.22.md (pfind.c:14) */
#define ALLPROC_VA_1422          0xffffffff837c9ea0ULL  /* allproc list head. verified_offsets_14.22.md */
#define ALLPROC_LOCK_VA_1422     0xffffffff837c9e80ULL  /* allproc sx_lock. verified_offsets_14.22.md */
#define STACK_CHK_GUARD_VA_1422  0xffffffff83b5c310ULL  /* __stack_chk_guard canary. verified_offsets_14.22.md */
#define M_CRED_VA_1422           0xffffffff81cd3d50ULL  /* ucred malloc tag (M_CRED). verified_offsets_14.22.md */

/* --- IPMI UMA zones  -  GRADE [I] (verified_offsets_14.22.md) --- */
#define IPMI_GLOBAL_STATE_VA_1422     0xffffffff8277e218ULL /* IPMI global lock + request list. verified_offsets_14.22.md */
#define IPMI_CONNECTREQUEST_ZONE_1422 0xffffffff8277e228ULL /* ConnectRequest UMA zone. verified_offsets_14.22.md (conn_alloc:24) */
#define IPMI_CHANNELBUFCTRL_ZONE_1422 0xffffffff8277e230ULL /* ChannelBufCtrl UMA zone. verified_offsets_14.22.md (conn_alloc:37) */

/* --- sysctl OID RVAs (kind-flip targets)  -  GRADE [I] (sysctl_oid_krw_technique.md) --- */
/* These are expressed as RVAs in the source file, not unslid VAs. */
#define OID_SMP_CPUS_RVA_1422     0x290f9e8ULL  /* kern.smp.cpus OID base (read target). sysctl_oid_krw_technique.md */
#define OID_SMP_MAXCPUS_RVA_1422  0x290f8c0ULL  /* kern.smp.maxcpus OID base (write target). sysctl_oid_krw_technique.md */
#define WALKCOUNTER_RVA_1422      0x3dc4438ULL  /* p1003_1b.prioritized_io counter. sysctl_oid_krw_technique.md */
#define NODEMUTEX_RVA_1422        0x350f2f0ULL  /* AIO notification mutex (safe read addr). sysctl_oid_krw_technique.md */
#define ALLPROC_LOCK_RVA_1422     0x35c9e80ULL  /* allproc sx_lock RVA. sysctl_oid_krw_technique.md */
#define SYSCTL_HANDLE_INT_RVA     0x478758ULL   /* sysctl_handle_int handler. sysctl_oid_krw_technique.md */

/* --- KASLR anchors  -  mixed grade --- */
/* retStatic is the .text RVA of a known call-return used for the KASLR leak.
 * Per sysctl_oid_krw_technique.md it matches a real call-return in both 14.00
 * and 14.22, so it is treated as carrying to 14.00. [I] (static, carried). */
#define RET_STATIC_RVA           0x868650ULL    /* KASLR leak return-address offset. sysctl_oid_krw_technique.md */
/* KBASE_14_00 is the LIVE 14.00 runtime kernel base observed on a retail
 * console, distinct from the 14.22 static image base. [M] on 14.00. */
#define KBASE_14_00              0xffffffffdb000000ULL /* live 14.00 kernel base. sysctl_oid_krw_technique.md / STATUS.md */

/*
 * ==========================================================================
 * 14.00 CAVEAT (repeat, by design)
 * ==========================================================================
 * Every struct offset above is the 14.22 layout. It is ASSUMED identical on
 * 14.00 (FreeBSD 11 base + Sony additions) but is UNVERIFIED there because the
 * 14.00 kernel is encrypted and cannot be decompiled. Treat 14.00 struct
 * offsets as grade [I] (assumption) until a live 14.00 anchor validates each
 * one. Before any 14.00 kernel write, re-check the target value (e.g. read an
 * OID's oid_kind via its MIB) rather than trusting a carried-over offset.
 * ==========================================================================
 */

#endif /* KERNEL_TYPES_14_22_H */
