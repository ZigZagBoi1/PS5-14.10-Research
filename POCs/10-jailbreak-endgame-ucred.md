# POC 10: Jailbreak endgame - the ucred / rootvnode patch plan once kernel R/W exists (roadmap, nothing run)

**Status: [ANALYSIS] - static analysis only, never run on a console.**

This is the least-proven document in the set. Every other POC describes something that was at least observed as a browser/userland primitive or an attack-surface measurement. This one does not. It is a pure roadmap whose first step is a capability the project does not have: a working kernel read/write primitive. Nothing below has been executed, and none of it is reachable until that missing primitive exists and is demonstrated on hardware.

## Summary

This POC records the post-exploitation plan for turning a kernel read/write primitive into a jailbreak on PlayStation 5. The plan is the standard FreeBSD/PS5 credential patch: locate our own process in kernel memory, read its credential pointer, overwrite the credential fields that gate privilege (uid, real uid, jail pointer, Sony capability words, auth id), then redirect the process file-descriptor table's root and current-directory vnodes to the real root vnode to escape the filesystem jail. [I]

The precondition is the headline, not a footnote. The source document frames its own first step as "we have kernel read/write" and carries the banner "Nothing here has been run on a console." (`findings/kernel/jailbreak_endgame.md`). The project has no demonstrated kernel read at a known address, no kernel write, and no controlled kernel corruption, so step zero of this plan is unmet. [I]

Every offset in the plan is from static analysis of the 14.22 kernel image. The live targets are 14.00/14.10, whose global addresses differ. The struct layouts are expected to match (same FreeBSD base, same Sony additions) but that expectation is itself inference, not a measurement on the target build. [I]

## What it (the analysis) establishes

- A concrete, internally consistent write plan exists on paper: from a known proc address, 4 kernel reads plus 9 kernel writes produce uid=0, an escaped jail, full Sony capability bits, a privileged auth id, and a root-vnode filesystem escape. This is the plan as analyzed, not a result. [I]
- Candidate struct offsets for the patch targets were derived from decompiled 14.22 functions: `proc+0x40` (p_ucred) and `proc+0x48` (p_fd) from the setuid/rootvnode decomps; `ucred+0x04`/`+0x08` (uid/ruid), `ucred+0x30` (cr_prison), `ucred+0x58` (sceAuthId), `ucred+0x60`/`+0x68` (sceCaps); and `filedesc+0x08`/`+0x10` (fd_cdir/fd_rdir). All are graded inferred in the source. [I]
- A process-lookup method is specified: walk `pidhashtbl` with the `pid & pidhash_mask` bucket index, follow the `proc+0xC0` hash chain, and match `proc+0xBC` (p_pid) against our own PID, derived from the decompiled `pfind` routine. [I]
- Candidate unslid 14.22 global addresses for `prison0`, `rootvnode`, `pidhashtbl`, and `pidhash_mask` are published in the committed offsets document. They are 14.22 values and are not the live 14.00 addresses. [I]
- A published-source offset family for the separate debug-settings / QA-flags target on 14.00/14.10 is cross-checked against the 14.22 image in the offset-audit document. That audit is explicit that it is "an offset audit, not a kernel write or proof that the menu is enabled." [I]

## What this does NOT prove

- **Not demonstrated on hardware.** No part of this plan has been run on a console. There is no capture of any step, because no step has executed. [I]
- **No kernel read.** The project has no demonstrated arbitrary kernel read at a known address. The entire plan assumes one. [I]
- **No kernel write.** There is no demonstrated kernel write and no demonstrated controlled corruption of any kernel object. The 13 read/write operations are a wish-list predicated on a primitive that does not exist. [I]
- **No jailbreak.** uid=0, jail escape, and filesystem access are described, not achieved. No privilege has been escalated.
- **Reachability of the prerequisite is untested.** The primitive this plan consumes would itself come from an unproven kernel bug chain; whether that chain is even reachable from the WebKit/loader sandbox (the relevant syscalls may be filtered pre-dispatch) is unknown and untested.
- **Offsets are 14.22 and inferred.** The addresses are from the 14.22 static image. The live targets are 14.00/14.10. Global addresses will differ; the layout match is an assumption. Writing a wrong offset into a live kernel does not produce a clean failure.
- **Reliability and win-rate are unknown.** Because nothing has run, there is no success rate, no stability figure, and no sense of how often a mis-patch would panic.
- **Panic / console-crash is a real outcome.** A bad credential or filedesc write, a stale KASLR slide, or a layout mismatch between 14.22 and the live build can crash the kernel. Nothing here is close to working, and nothing here should be read as implying it is.
- **The KASLR-slide source is an open question.** The source document lists "how do we get the first kernel pointer" as unresolved. Without a slide, none of the 14.22 global addresses can be de-relocated onto the live target.
- **Tethered only.** Even a hypothetical success would not persist. PS5 Secure Boot verifies the kernel before execution, so the full chain would have to re-run every boot. [I]

## The bug / mechanism

There is no bug in this document. This POC is the credential-manipulation mechanism that a jailbreak applies *after* a kernel bug has already yielded read/write. The mechanism being manipulated is the FreeBSD/PS5 privilege model:

- Privilege decisions key off a per-process `ucred` credential structure, pointed to by `proc+0x40`. Setting `cr_uid`/`cr_ruid` to 0 passes root checks; setting `cr_prison` to the address of the root jail `prison0` makes `jailed()` return false; setting the Sony capability words and auth id to privileged values passes Sony's capability and auth gates. [I]
- Filesystem confinement keys off the process file-descriptor table at `proc+0x48`, whose `fd_cdir` (`+0x08`) and `fd_rdir` (`+0x10`) vnodes define the current and root directories. Pointing both at the kernel's real `rootvnode` escapes the chroot-style jail. [I]
- The source notes two caveats it has not resolved: the thread also caches a credential copy (`td_ucred`), so patching the process credential may need to be paired with the thread copy; and Sony's MAC policy module sits on top of these checks, so credential patching alone may be insufficient and the MAC ops may need neutralizing. Both are flagged as open, not solved. [I]

All of the above is a description of how the target works, inferred from decompilation. It is not a demonstration that these writes have the described effect on the live build.

## Exploitation plan (as analyzed)

This is the sequence summarized from the committed roadmap and offset documents. It is pseudocode for understanding only. It assumes working `kread`/`kwrite` helpers and a resolved KASLR slide, neither of which the project has.

```
precondition: kernel read/write primitive  <-- NOT ACHIEVED
precondition: KASLR slide resolved          <-- method unresolved in source

1. locate self:
   bucket = pidhashtbl + (our_pid & pidhash_mask) * 8
   proc   = kread64(bucket)
   while proc != 0:
       if kread32(proc + 0xBC) == our_pid: break
       proc = kread64(proc + 0xC0)

2. credential patch:
   ucred = kread64(proc + 0x40)
   kwrite32(ucred + 0x04, 0)                 # cr_uid  = 0
   kwrite32(ucred + 0x08, 0)                 # cr_ruid = 0
   kwrite64(ucred + 0x30, &prison0)          # escape jail
   kwrite64(ucred + 0x60, -1)                # sceCaps[0]
   kwrite64(ucred + 0x68, -1)                # sceCaps[1]
   kwrite64(ucred + 0x58, <privileged authid>)

3. filesystem escape:
   fd = kread64(proc + 0x48)
   kwrite64(fd + 0x08, &rootvnode)           # fd_cdir
   kwrite64(fd + 0x10, &rootvnode)           # fd_rdir

4. verify: getuid() == 0; attempt to open "/"
```

The committed roadmap tallies this as 4 reads plus 9 writes for a full jailbreak, and lists optional later steps (setting the QA/debug-settings flags, installing custom syscalls, disabling kernel-text write protection) that are even further from reach. The debug-settings offset work is a separate published-source audit that also depends on a kernel write and does not establish one. [I]

## Method & tools

- Static reverse engineering of PS5 kernel firmware images with Ghidra / IDA, per the repository methodology (`POCs/METHODOLOGY.md`). The offsets and the process-lookup algorithm in this plan were read out of decompiled 14.22 functions (the setuid, rootvnode-set, jail, and pfind routines named in the source documents). [I]
- No console, no emulator, and no runtime probe was involved in this document. It is a plan written against decompiler output. The 14.00/14.10 debug-settings offsets were additionally cross-referenced against published external SDK source, as recorded in the offset audit; that cross-reference is published-source agreement, not a live read of the target. [I]

## Evidence (committed files)

- `findings/kernel/jailbreak_endgame.md` - the roadmap itself. Frames its first step as "we have kernel read/write," carries the banner "Nothing here has been run on a console," and closes with "This document is a roadmap only. Nothing here has been tested on a console." Contains the ucred layout table, the pidhashtbl lookup, the write plan, the MAC and thread-credential caveats, the open KASLR-slide question, and the tethered-only note. [I]
- `findings/kernel/verified_offsets_14.22.md` - the 14.22 offset tables for proc, thread, ucred, and filedesc, the pfind algorithm, the rootvnode-escape fields, the "Jailbreak write plan (VERIFIED)" 13-operation sequence, and the unslid 14.22 global addresses for `prison0`, `rootvnode`, `pidhashtbl`, and `pidhash_mask`. Despite the "VERIFIED" label in its heading, these are decompilation-derived 14.22 values with per-row source citations; graded inferred here, and its own "Remaining unknowns" list includes the KASLR slide method and the 14.00-vs-14.22 differences. [I]
- `findings/kernel/debug_settings_1400_offset_audit_2026-12-05.md` - the published-source offset family for the optional debug-settings / QA-flags target on 14.00/14.10, cross-checked against the 14.22 image. States plainly it is "an offset audit, not a kernel write or proof that the menu is enabled," that the activation gate requires a kernel base and a controlled kernel read/write first, and that the dormant post-jailbreak code is "not ready to activate as written." [I]

## Scope & limits

- This is a roadmap predicated on a capability the project has not achieved. It is correctly the least-proven document of the set: a plan whose first line is a primitive that does not exist.
- All numbers are 14.22 static values. The live targets are 14.00/14.10 and their global addresses differ; the struct-layout match across builds is an assumption, not a measurement.
- No KASLR-slide source is settled, so even the 14.22 globals cannot yet be de-relocated onto a running target.
- A hypothetical success would be tethered only - PS5 Secure Boot re-verifies the kernel each boot, so the full chain would have to re-run every time, and nothing here bypasses that chain.
- Treat a wrong offset, a stale slide, or a layout mismatch on a live write as a likely kernel panic. Nothing in this document is close to working, and nothing in it should be read as implying otherwise.
