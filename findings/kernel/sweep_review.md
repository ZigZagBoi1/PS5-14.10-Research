# PS5 kernel 14.22 — whole-kernel copy sweep

Source: `V14.22/PS5_kernel_1422.elf`. LOCAL ONLY. Static analysis only; nothing was run on a console or against real hardware. Addresses are at the link base.

## Method

Every direct call to `copyin`, `copyout`, `copyinstr`, `memcpy` and `bcopy` in the kernel text was located (5,461 call sites) and classified by disassembly:

- where the kernel-side buffer is (stack, global, or other);
- whether the length argument is a constant;
- whether a compare, mask or conditional move on the length register appears in the 120 instructions before the call.

206 sites write to a stack or global buffer with a non-constant length. 61 of those show no bound check nearby. The heuristic is crude in both directions (it flagged several sites I had already read and found bounded), so it was used only to pick what to read. The 30 functions behind the most suspicious sites were decompiled into `decomp_sweep/` and read; so were the callers of every helper that copies an unchecked caller-supplied length.

## Result

- **User-supplied lengths:** every `copyin` into a stack or global buffer that I read is bounded. No unprivileged stack overflow was found this way.
- **Device-supplied lengths:** one real defect, H8 below, in the PlayStation Link USB adapter driver. It is reachable from a USB device, not from a process.
- **Secure-module-supplied lengths:** one place where the kernel does not check lengths in a message from the secure module (H9).

Correction: this section originally called the driver "PS VR2 link". It is the PlayStation Link ("pslink") USB adapter driver; PS VR2 is a different driver family (`hmd2_*`). Attach conditions are now in BR-005 section 4.1.

## H8. PlayStation Link adapter driver: length underflow and unbounded reassembly on USB input

Function: `pslinkDevice_v2Link_mgr_cdcCbHdlr`, `0xffffffff804a3fc0` (the name comes from its own log strings). It is called from `pslinkDevice_v2Adapter_cdcCbHdlr` (`0xffffffff8080ab70`) for each completed CDC read from the adapter. Reads are requested 0x200 bytes at a time.

What it does with a transfer of type 1:

1. Splits the transfer into COBS frames (zero-delimited).
2. Decodes each frame into a 0x200-byte stack buffer with `pslinkSys_cobsDecode` (`0xffffffff80e1b710`), which returns the decoded length.
3. Looks at the first decoded byte. If bit 3 is clear the frame is a complete message. If bit 3 is set it is a fragment, and the payload is appended to a **256-byte** stack buffer through a running pointer:

```
804a4303: js    first_fragment            ; sign of second decoded byte
804a430c: mov   rdx, [rbp-0xd98]          ; decoded length
804a431a: lea   rsi, [rbp-0x22e]          ; decoded data + 2
804a4321: add   rdx, -2
804a4328: call  memcpy                    ; continuation fragment
...
804a44b8: mov   rdx, [rbp-0xd98]
804a44c6: lea   rsi, [rbp-0x22d]          ; decoded data + 3
804a44d1: add   rdx, -3
804a44d5: call  memcpy                    ; first fragment
```

Two problems, both confirmed in the machine code:

- **Length underflow.** Nothing checks that the decoded length is at least 2 (or 3) before the subtraction. The decoder returns lengths of 0, 1 and 2 for short frames. A frame that decodes to the single byte `0x08` has the fragment bit set, takes the continuation path (the second byte of the zero-initialised buffer is 0), and calls `memcpy` with a length of 2^64 − 1. A three-byte transfer, `02 08 00`, is enough by my reading. Correction after emulation: the kernel's `memcpy` checks whether `dst + n` wraps and, if so, executes a deliberate `ud2` before copying anything. So this ends in an invalid-opcode trap (expected: panic) with no memory corruption. See BR-005 sections 3.3 and 5.
- **No bound on reassembly.** The running pointer starts at the 256-byte buffer and is never checked against its end, while one decoded frame can be up to about 0x1fe bytes. With reads capped at 0x200 bytes the total appended in one callback stays under 0x200, which overruns the 256-byte buffer into the adjacent 0x200-byte decode buffer but stops short of the stack canary. So today this corrupts the function's own working data rather than its return address. It is one buffer-size change away from being worse.

A related flaw in the decoder itself: when a block fills the output buffer exactly and more input follows, it writes a separator zero one byte past the end, and after that its remaining-space calculation goes negative and is compared as unsigned, so later blocks are copied with no bound. With this caller (0x200-byte input, 0x200-byte output) the input is too short to reach that state. It would matter for any future caller with a smaller buffer.

Reachability:

- Needs a USB device that the kernel attaches as the PlayStation Link adapter, so physical access to a USB port. I have not read the attach path, so I do not know what a device must present (IDs, descriptors, any authentication) before this callback runs. The driver family does have signature checking (`pslinkCrypto_checkSig`), but this is the transport layer underneath it and I saw no authentication check in the callback.
- I am relying on the USB stack to deliver no more than the 0x200 bytes requested.
- Not tested against hardware.

Fix: reject frames whose decoded length is below the header size before subtracting; check the reassembly pointer against the buffer end before each append; in the decoder, check capacity for the separator byte and compare remaining space as signed or before advancing.

## H9. Kernel trusts lengths in secure-module I/O requests

`ioTask` (`0xffffffff8074e5a0`), called from `ioMsgHandler`, services I/O requests that arrive from the secure module. Request type 7 passes a length taken from the message straight to `0xffffffff805a3e40`, which copies that many bytes into a 2,020-byte stack buffer with no check, and then copies a second message-supplied length back out of it.

The message comes from the secure module, not from userland, so this is not reachable by an ordinary attacker. It means a compromised or buggy secure module can corrupt the kernel stack. Recorded for completeness.

## Sites read and found bounded

| Function | Copy | Why it is safe |
|---|---|---|
| `0xffffffff8058c440` (umtx) | `copyin` to 0x18-byte stack struct | length must be ≤ 0x18 |
| `0xffffffff8058b0b0` (umtx) | `copyin` to 1,024-byte stack buffer | chunked, at most 0x80 × 8 bytes per pass |
| `sys_set_timezone_info` | `copyin` to 0x2000-byte global | count must be 1–0x200, × 16; also credential-gated |
| `gc_frame_submit_internal` | `copyin` to stack | chunked, at most 0x20 × 16 bytes |
| `0xffffffff80b946b0` | `copyin` to 1,032-byte stack buffer | chunked, at most 0x80 × 8 bytes |
| `DPFS2_QUERY_NAPS_INFO` | `copyin` to stack | count must be 1–0x40, × 8 |
| `sys_randomized_path` | `bcopy` to 256-byte stack buffer | stored length is set only from a `copyinstr` capped at 0x100 |
| `sysctl_kern_proc_apphostoverlaypath` | `memcpy` to/from 1,024-byte stack buffer | old length ≤ 0x400, new length ≤ 0x3ff; auth-ID gated |
| `sceSblMp4SyshubSetTlbs` | `memcpy` to 500-byte stack buffer | chunked, at most 15 × 32 bytes |
| `0xffffffff80521830` | `memcpy` to 518-byte stack buffer | length must be 1–0xfc |
| camera `utilSetRegistry` (`0xffffffff80ba0fa0`) | `memcpy` to 1,032-byte stack buffer | signed check `< 0x401` would pass a negative length, but its only caller passes the constant 0x180 |
| HMD helpers `0xffffffff80e0acf0`, `…e0af30`, `…e0b1e0`, `…e01ed0` | `memcpy` to small stack buffers, length unchecked in the helper | every caller passes a constant (0x18, 0x10, 8, 0–2) |

The helpers in the last two rows are safe only because of how they are called today.

## Not read

- 31 of the 61 flagged sites, mostly in unnamed functions (`0xffffffff805214f0`, `0xffffffff805219c0`, `0xffffffff80723250`, `0xffffffff8072c120`, `0xffffffff80d7ddb0`, `0xffffffff809f9360`, `0xffffffff8064dd40`, `0xffffffff80746380`) and the other PlayStation Link functions (`pslinkService_v2Dfu_actionCb`, the `0xffffffff80b0d4xx` and `0xffffffff80b6f9xx` global-buffer copies).
- The 145 sites where a compare was seen nearby. The compare may not be the right one.
- The 1,467 variable-length copies into heap or unclassified destinations, which need allocation-size tracking this sweep does not do.
- Copies done through wrappers rather than the five functions above.
