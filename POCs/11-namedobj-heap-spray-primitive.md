# POC 11: kernel heap-spray / groom primitive - namedobj_create/delete (557/558)

**Status: the alloc / free / reclaim cycle is CONFIRMED on retail 14.00 [M]** (live UDP data,
multiple fires, 2026-12-05; `../findings/state/DISCOVERIES.md` L72-73, L101, and the
"NEW PRIMITIVE: namedobj_create/delete (557/558)" section of `../findings/state/STATUS.md`). This is a
heap grooming / spray primitive. It is **not** a kernel memory-corruption primitive, **not** a
use-after-free, and **not** kernel read/write by itself. The forward leads from it (arbitrary-free,
type confusion) are **[I] inferred / unproven**.

Grades: [M] measured on a retail console with committed data; [R] reported; [I] inferred from static
decompilation. Offsets/zones below are from the 14.22 decompilation; the live confirmation is on 14.00.

---

## 1. What the primitive gives you

Three controllable operations on the kernel 32-byte `malloc` zone, all reachable from the WebKit/loader
sandbox with **no credential gate**:

- **Allocate** (`namedobj_create`, syscall 557): makes two zone allocations and returns a
  kernel-assigned ID. You control 8 bytes of content and the 32-byte name buffer.
- **Free** (`namedobj_delete`, syscall 558): frees both allocations by ID.
- **Reclaim**: a `create` after a `delete` re-uses the freed slot. Confirmed end to end on 14.00:
  ID `0x9F` freed, then re-created into the same slot with the generation bumped to `0x209F`
  (same low 16 bits `0x9F`, generation `+0x20`). [M]

Confirmed scale on 14.00: 8 objects in one chain [M]; and a 270-call chain of 130 `create` + 130
`delete` (IDs `0x9F`..`0x120`), all succeeding, in a single ROP batch [M]
(`../findings/state/DISCOVERIES.md` L101).

---

## 2. The objects and the pointers (14.22 layout)

`create` makes **two** allocations in the same malloc type/zone `0xffffffff82aca850`:

```
name buffer   malloc(0x20)   <- 32 bytes, your name string copied in (up to 0x20)
object        malloc(0x18)   <- 24 bytes, the named-object record
```

Object record layout (24 bytes):

```
object + 0x00 : void*   name_buffer      <- kernel pointer to the 0x20 name buffer (set by the kernel)
object + 0x08 : u64     user_value       <- 8 bytes YOU control (create arg2 / args[1])
object + 0x10 : (id-table / internal)
```

The ID you get back is allocated from a **per-process id-table** reached through the thread/proc at
`*(*(td + 8) + 0xc48)`. The type/flags word is `create` arg3 masked `(& 0xffff) | 0x1000`.

Both frees in `delete` return memory to the same 32-byte zone, so each `delete` is **two 32-byte-zone
frees** (name buffer, then object).

---

## 3. How it works (from the decompilation)

Source: Ghidra decompilation of the 14.22 kernel ELF - `sys_namedobj_create @ 0xffffffff80ceee40`,
`sys_namedobj_delete @ 0xffffffff80ceefc0` (`sys557_namedobj_create.c`, `sys558_namedobj_delete.c`).

### create (557)

1. If the name pointer (`args[0]`) is NULL -> `EINVAL (0x16)`.
2. `malloc(0x20, zone 0x82aca850, M_ZERO|WAITOK)` -> name buffer.
3. Copy the user name into it (`copyinstr`-style, length `0x20`). On failure, free and return.
4. `malloc(0x18, same zone)` -> object. Write `object[0] = name_buffer` and
   `object[1] = args[1]` (your 8 controlled bytes at `+0x08`).
5. Allocate an id-table slot and insert `(flags, object, name_buffer)`. On failure, free both ->
   `ENOMEM (0x23)`.
6. Store the new ID in the syscall return slot (`td + 0x408`) and return 0.

### delete (558)

1. Look the object up by ID in the per-proc id-table (`args[0]` = ID, flags `| 0x1000`).
   Not found -> `ESRCH (3)`.
2. Remove it from the id-table and unlock.
3. **`free(*object, zone)`** -> frees the pointer stored at `object + 0x00` (normally the name buffer).
4. `free(object, zone)` -> frees the object record.
5. Return 0.

The step-3 detail is the important one: `delete` frees **whatever pointer sits at `object + 0x00`**.
In normal use that is the kernel-set name-buffer pointer, so it is safe.

---

## 4. Why it matters, and the honest limits

**As a grooming tool (confirmed, usable now [M]):** you can deterministically shape the 32-byte malloc
zone - fill it with sprays (`create`), punch holes (`delete`), and re-fill (`create`) - with 8
attacker-controlled bytes per object. That is exactly the heap control a UAF/overlap exploit needs to
place controlled data into a freed victim slot. Sibling primitive: `evf_create/delete (538/539)` gives
the same alloc/free/reclaim in the **0x58-byte** evf zone (`zone 0x82e34220`), also confirmed on
14.00 [M] (`../findings/state/DISCOVERIES.md` L84-86) - use it to groom the 0x58 class (which matches
the IPV6_RTHDR and AIO-entry sizes).

**Two forward leads (both [I], unproven):**

1. **namedobj delete as an arbitrary free.** `delete` does `free(*(object + 0x00))`. If the bytes at
   `object + 0x00` could be attacker-controlled - by overlapping a namedobj object with another
   controllable 32-byte-zone allocation - then `delete` would free an attacker-chosen kernel address.
   That requires a separate overlap/corruption primitive first; it is not demonstrated.
2. **Same-zone type confusion.** Spray namedobj objects over a freed 32-byte-zone victim struct that
   holds dereferenceable kernel pointers, so the kernel reads attacker bytes as a pointer. No suitable
   32-byte victim has been confirmed; this is a search lead.

**Hard limit on reliability:** the per-CPU UMA magazines are randomized per boot (SHA-1-keyed CSPRNG,
random-index pop), so **reclaim is probabilistic, not LIFO** (`../findings/state/DISCOVERIES.md` L220).
Spraying many objects raises the odds that one lands in the target slot, but no single create is
guaranteed to reclaim a specific freed slot.

**What this is NOT:** no kernel read, no kernel write, no controlled corruption, no jailbreak. It is a
reachable, confirmed heap-grooming primitive - a building block, not an exploit.

---

## 5. Quick reference

| Item | Value | Grade | Source |
|---|---|---|---|
| namedobj_create syscall | 557 (`sys_namedobj_create @ 0xffffffff80ceee40`) | [M] reachable on 14.00 | DISCOVERIES L72 |
| namedobj_delete syscall | 558 (`sys_namedobj_delete @ 0xffffffff80ceefc0`) | [M] reachable on 14.00 | DISCOVERIES L73 |
| malloc zone / type | `0xffffffff82aca850` | [I] 14.22 static | sys557/sys558 decomp |
| name buffer size | `0x20` (32-byte zone) | [I] 14.22 static | sys557 decomp |
| object size | `0x18` (32-byte zone) | [I] 14.22 static | sys557 decomp |
| object+0x00 | name-buffer pointer (freed by delete) | [I] 14.22 static | sys558 decomp |
| object+0x08 | 8 user-controlled bytes (create arg2) | [I] 14.22 static | sys557 decomp; DISCOVERIES L72 |
| id-table handle | `*(*(td+8)+0xc48)` | [I] 14.22 static | sys557/sys558 decomp |
| create->delete->reclaim | ID 0x9F -> 0x209F (generation +0x20) | [M] on 14.00 | DISCOVERIES L73 |
| chain scale | 130 create + 130 delete, IDs 0x9F..0x120 | [M] on 14.00 | DISCOVERIES L101 |
| reclaim determinism | probabilistic (randomized UMA magazines) | [R]/[I] | DISCOVERIES L220 |
| sibling 0x58-zone spray | evf_create/delete 538/539, zone 0x82e34220 | [M] on 14.00 | DISCOVERIES L84-86 |

*14.00 note: the create/delete/reclaim behavior is confirmed live on 14.00; the zone address and
struct offsets in this doc are 14.22 static values, assumed to carry to 14.00 (the 14.00 kernel is
still encrypted, so unverified there).*
