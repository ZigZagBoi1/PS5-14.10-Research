# Methodology

How the findings in this repository are produced and graded. This is an open research project run as
a hobby, not a product. The purpose of this document is simple: the process is reproducible and the
evidence is real — not that the conclusions are flattering.

## Operator-run on retail hardware

Every on-console result is produced by running a probe against the researcher's own retail PS5 on an
isolated LAN, and keeping the raw capture. Nothing on-device is simulated. Captures are dated and
retained even when a run fails or disproves an earlier claim — the failures are part of the record,
not swept away.

## The probe framework

- Probes are small Lua or JavaScript scripts, each with an ID (e.g. `p563`) and a dated capture under
  `../details/`. The runner source is in `../tools/` (`send_probe.py`).
- The WebKit path is served and its output captured through the host plus a beacon/UDP channel; the
  Lua path runs through the loader.
- Thousands of dated captures accumulate across dozens of phases. Crucially, the numbers
  **cross-validate** — per-boot KASLR bases, kernel-pointer low bits, and slide deltas stay
  internally consistent across independent runs. That internal consistency across separate artifacts
  is itself evidence; it is not something a single fabricated value reproduces.

## Static analysis

- Ghidra / IDA decompilation of firmware images (13.60, 14.22) ties observed behavior to concrete
  RVAs; FreeBSD symbol matching names functions where it can, and names derived otherwise are marked
  as descriptive aids, not verified symbols.
- A claim taken from decompilation is cross-checked against on-console behavior before it is graded
  `[M]`.

## Offline function-level emulation

- Individual kernel handlers are executed under an emulator against **real firmware bytes**
  (function-level emulation) to validate control flow and struct offsets without a console. These
  results are graded as simulated — emulation of real bytes is explicitly **not** retail-hardware
  behavior, and is never presented as an on-device result.

## Evidence grading

- **[M] measured** — observed on a retail console with a committed capture.
- **[R] reported** — a collaborator/external result, or an on-device result whose raw capture is not
  committed in this repo.
- **[I] inferred** — reasoned from source or analysis, not directly observed.
- Full milestone credit requires a named evidence gate. Unproven gates get **zero**, not speculative
  partial credit (`../findings/PROGRESS_AUDIT.md`).

## Honesty discipline

- Dead ends and retractions are documented with root causes (`../findings/DEAD_ENDS.md`,
  `../findings/ATTACK_SURFACE.md`): 80+ mapped dead ends, and explicit retractions where a
  previously-posted result was later disproven.
- Later counter-evidence overrides earlier positive headlines. A nonnegative return code, a writable
  userland value, or a loader crash does **not** establish kernel exploitation.
- Independent reproduction is the strongest grade; both external confirmations and refutations are
  recorded (see the index).
