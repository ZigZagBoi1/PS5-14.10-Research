# Proof-of-concept index — PS5 14.00 / 14.10

Open, reproducible security research. Each document below records a **demonstrated stage** of the
WebKit → kernel chain: what it does, how it was produced, the exact evidence behind it, and — just
as importantly — what it does **not** establish. Nothing here claims arbitrary kernel read/write or a
working jailbreak; those are in active development and are not credited until their evidence gate is
met (`../findings/PROGRESS_AUDIT.md`).

## How to read these

Every claim carries a grade:

- **[M] measured** — observed on a retail console with a committed raw capture in this repo.
- **[R] reported** — a collaborator/external result, or an on-device result whose raw capture is not
  committed here.
- **[I] inferred** — reasoned from source/decompilation/analysis, not directly observed.

Grades are deliberately conservative: an uncommitted capture is `[R]`, not `[M]`, even where the
progress audit credits the milestone. Each POC cites in-repo evidence files by exact path.

## The POCs

| # | Stage | What it is |
|---|---|---|
| [01](01-fontface-uaf-heap-leak.md) | FontFace UAF → heap-pointer disclosure | `FontFaceSet::load()` UAF: a 192-byte ArrayBuffer reclaims the freed `CSSFontFace`; the engine writes two live heap pointers at +0x58/+0x68, readable from script. Cross-firmware (14.00/14.10). |
| [02](02-canvas-uaf-rw-primitive.md) | Canvas2D UAF → in-process R/W channel | CVE-2026-43720: bidirectional alias over Canvas2D numeric fields (WebProcess-side, not kernel). |
| [03](03-userland-rip-control.md) | Userland RIP control | On-device instruction-pointer redirect via forged-vtable dispatch; walk reproduced on a second retail board. |
| [04](04-native-exec-rop-syscalls.md) | Native execution + ROP syscalls | `thr_create`/`thr_new` real threads; child threads run BSD syscalls via `fn_addr` ROP; `fcall_with_rax`. |
| [05](05-kaslr-base-oracle.md) | Per-boot KASLR base oracle | Kernel image base + slide each boot via the page-fault-code oracle (presence, **not** a read). |
| [06](06-webkit-codeexec-14.00.md) | WebKit code-exec path on 14.00 | The 14.00 userland code-execution path (galberik-derived) and the confirmed 14.00 offsets. |

## Chain status (honest)

Stages 01–05 are demonstrated browser/userland primitives and attack-surface measurements. They do
**not** yet compose into controlled kernel memory corruption. Kernel read/write is in active
development; the chain is assembled in code but has **no on-device end-to-end run**, and every
on-device kernel-R/W check in the rubric is 0. What is missing is a kernel *read* at a known
address — not the base, which the stage-05 oracle already measures per boot. See
`../findings/PROGRESS_AUDIT.md` for the full weighted rubric.

## Independent confirmations and refutations

Reproduction by others is the strongest signal, so both confirmations and refutations are recorded:

- **FontFace UAF** — validated by two independent researchers (ng643, lunarshe11). [R]
- **Cross-firmware exploitability (14.00 + 14.10)** — issue #155. [R]
- **RIP-control walk** — reproduced on a second retail 14.10 board (issue #295). [R]
- **`physhm` write claim** — independently **refuted** (DEM9N101) and kept as a retraction, not
  removed. [R]

## Methodology

See [METHODOLOGY.md](METHODOLOGY.md): how probes are run on retail hardware, captured, graded, and
cross-checked, and how dead ends and retractions are handled.
