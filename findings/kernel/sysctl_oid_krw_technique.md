# Sysctl OID Kind-Flip Kernel R/W Technique

**Source:** STATE.md (14.00 bench, Relapse methodology)
**Status:** Infrastructure validated on 14.00 (KASLR, worker-park, UAF stage 1 survive).
Race not yet won on 14.00. Requires AIO multi_wait UAF + concurrent threads.

## How It Works

The sysctl OID (Object IDentifier) for a kernel variable like `kern.smp.maxcpus` has:
- `oid_kind` at +0x14: permission bits (0x80048002 = read-only on PS5)
- `oid_arg1` at +0x18: pointer to the kernel variable's storage
- `oid_name` at +0x28: string pointer
- `oid_handler` at +0x30: handler function (sysctl_handle_int)

### Step 1: Flip oid_kind to make it writable
- Original: `oid_kind = 0x80048002` (read-only)
- Target:   `oid_kind = 0x70048002` (writable, byte 3: 0x80→0x70)
- This is a 1-byte change at oid_base+0x17 (high byte of kind)
- Achieved via the UAF: craft AIO waiter nodes whose completion increments/decrements
  a counter at the oid_kind address, flipping the byte bit by bit

### Step 2: Overwrite oid_arg1 to point at target
- Once oid_kind is writable, use the same UAF mechanism to write to oid_arg1
- Set oid_arg1 = target kernel address

### Step 3: sysctl read/write through the OID
- `sysctl(kern.smp.maxcpus, READ)` → reads 4 bytes from *oid_arg1 → kernel read
- `sysctl(kern.smp.maxcpus, WRITE, value)` → writes 4 bytes to *oid_arg1 → kernel write

### Result: arbitrary kernel read/write, 4 bytes at a time

## 14.22 OID Addresses (from STATE.md, verified)

| OID | Base RVA | Kind | Arg1 RVA | Purpose |
|-----|----------|------|----------|---------|
| kern.smp.cpus (oid.a) | 0x290f9e8 | +0x14 | +0x18 | Read target |
| kern.smp.maxcpus (oid.b) | 0x290f8c0 | +0x14 | +0x18 | Write target |
| p1003_1b priority_scheduling (oid.c) | 0x2c326f8 | — | — | walkCounter flip |

### Other kernel addresses (14.22 RVAs, confirmed carrying to 14.00)
- `walkCounter` = 0x3dc4438 (MIB [9,7] p1003_1b.prioritized_io)
- `nodeMutex` = 0x350f2f0 (AIO notification mutex, safe read addr)
- `allprocLock` = 0x35c9e80 (confirmed sx_init("allproc"))
- `retStatic` = 0x868650 (KASLR leak return address offset)
- `kbase` = 0xffffffffdb000000 (confirmed on 14.00)

## sysctl_oid struct layout (FreeBSD, confirmed matching Relapse)

```
+0x00  oid_parent (list entry)
+0x08  oid_link (list)
+0x10  oid_number (int)
+0x14  oid_kind (uint32) ← THE TARGET for kind-flip
+0x18  oid_arg1 (void*) ← THE TARGET for read/write redirection
+0x20  oid_arg2 (int)
+0x28  oid_name (char*) ← used for derivation: string search → ptr → base = ptr - 0x28
+0x30  oid_handler (fn*) ← sysctl_handle_int (0x478758 on 14.22)
+0x38  oid_fmt (char*)
+0x40  oid_descr (char*)
```

## 14.22→14.00 Offset Carryover

STATE.md PROVED that .text RVAs carry between 14.00 and 14.22:
- retStatic 0x868650 matches a real call-return in both
- kbase pinned to 0xffffffffdb000000
- .data RVAs "very likely valid" but carry residual risk
- Safety net: pre-check oid_kind value via MIB before writing

## AIO Waiter Node Layout (from Relapse methodology)

The UAF reclaim spray uses AIO submit_cmd(669) to create "waiter nodes":
```
waiter[0] = kaddr of counter to increment on completion (target 1)
waiter[1] = kaddr of counter to increment on completion (target 2)
waiter[2] = kaddr to read (mutex/validation addr)
+0x20     = 0xFFFFFFFF (sentinel)
```

When the AIO completion fires, it increments the values at waiter[0] and waiter[1].
By aiming these at oid_kind, 16 increments flip byte 3 from 0x80 to 0x70.

## Implementation Status

1. KASLR leak: DONE (Phase 7 in kernel.js)
2. Worker-park: UNDERSTOOD (socketpair + blocked reads)
3. UAF trigger (663 wait): VALIDATED (Stage 1 survives on 14.00)
4. Reclaim spray: BUILT (Stage 2a, 16/16 accepted)
5. Race (concurrent 663 wait + spray): BUILT (Stage 2b) but NOT FIRED yet
6. Kind-flip: NOT YET IMPLEMENTED (needs the race to fire first)
7. kread/kwrite: NOT YET IMPLEMENTED (needs kind-flip first)
8. Jailbreak: DESIGNED (13 operations, verified_offsets_14.22.md)
