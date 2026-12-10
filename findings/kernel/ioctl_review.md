# PS5 kernel 14.22 — device ioctl review

Source: `V14.22/PS5_kernel_1422.elf`. LOCAL ONLY. Static analysis only; nothing was run on a console. Addresses are at the link base.

## Scope

The kernel has 146 character devices (found from their `cdevsw` tables). 132 have an ioctl handler, 128 of them distinct. All 128 are decompiled in `decomp_ioctl/`, one file per handler, named `ioctl__<device>.c`.

Two things I have not established and that decide how much any of this matters:

- **Which devices a sandboxed process can open.** That is set by devfs rules and per-device open checks, which I have not read. A handler with no credential check of its own may still be unreachable.
- **Which handlers check credentials in a callee.** 84 of the 128 have no credential check in their own body; that is an upper bound on "unchecked".

How the generic layer works matters for reading these: the kernel copies the ioctl argument in and out itself, sized by the command number, so `data` is a kernel buffer of a known size. Bugs come from user pointers and lengths *inside* that buffer, or from a handler assuming a bigger structure than the command encodes.

## Result so far

Seven handlers read. No memory-corruption bug found. Two hardening items.

| Device | Handler | Credential check in handler | Finding |
|---|---|---|---|
| `envelope` | `0xffffffff80e64…` (see file) | none | Length must be 0x1d0–0x40000; fixed 0x40000 allocation; copy-in and copy-out stay inside it; buffer wiped before free. No defect. |
| `crepo` | see file | none | Length must be 0x10–0x2000 and a multiple of 16; allocation, copy-in and copy-out all use that length. No defect. |
| `hmddfu` | see file | none | Send lengths are checked against the endpoint buffer sizes before allocation and copy. Receive copies min(received, buffer). The device state pointer is read once at entry without the lock and used throughout, so a detach during the call is a use-after-free, but that needs the headset to be physically unplugged mid-call. |
| `cloudsd` | see file | none | Lengths capped (0x400, 0x180, 0x8000) before every copy. See H6. |
| `rootparam` | see file | none | Length must be 0x801–0x8800 (or –0x100800); fixed 0x100800 allocation. See H7. |
| `otpctrl` | see file | none | Length capped at 0x1000 before copying into a zeroed 0x1000-byte stack buffer; magic checked. No defect. |
| `sbl_rp` | see file | none | Length capped at 0x100 before copying into a 0x100-byte global; the ioctl buffer is large enough for it. No defect. |

### H6. `cloudsd`: shared bounce buffers used outside the lock

Commands `0xc0304303` and `0xc0304304` copy the caller's input into a global buffer (`0xffffffff84034000` / `0xffffffff84038000`) **before** taking the device lock, hand the buffers' physical addresses to a secure-module service, and copy the result out of the global buffer **after** releasing the lock.

Two callers running these commands at the same time can therefore overwrite each other's input, or receive each other's output. No memory is corrupted and sizes stay in bounds, but one caller can end up with the result of another caller's operation. How serious that is depends on what the operation returns (the device is the cloud-save crypto service) and on who can open the device; I have established neither.

Fix: hold the device lock from the copy-in to the copy-out, or use per-call buffers.

### H7. `rootparam`: result bounds use the mode maximum, not the request length

After the secure module verifies the blob, it returns an offset and a size. The kernel checks `offset <= 0x800` and `size <= mode maximum` (0x8800 or 0x100800), then copies `size` bytes from `buffer + offset`. The allocation is 0x100800 bytes, so a returned size near the maximum with a non-zero offset reads up to 0x800 bytes past the allocation, and that data is then copied out to the caller.

The offset and size come from the secure module, not from the caller, so this is only reachable if the secure module returns values inconsistent with the input length. I have no reason to think it does. It is a missing defensive check, not a demonstrated bug.

Fix: also require `offset + size <= request length`.

## Triage table

All 128 handlers scored by: user-pointer copies inside the handler, variable-size allocations, variable-length copies, array indexing from the argument, and no credential check in the handler. Top of the list (columns: lines, switch cases, copyin, copyout, variable mallocs, variable-length copies, distinct callees, credential check seen, score):

```
cloudsd2                 600  10   6   3   0   7  15 gate  57
cloudsd                  318  10   5   1   0   5  12 -     46   (read)
hmddfu                   295   0   2   3   3   3   2 -     45   (read)
g_ctl                    246   0   3   2   3   2   1 -     41   stock GEOM
bar                      393   8   2   1   2   3   1 -     37
pup_update               365  15   3   2   1   1   9 -     32
npdrm                    562  18   2   4   0   1  13 gate  26
a53io                    298   5   1   1   2   2  17 gate  23
usb                      154   0   0   6   0   1   2 gate  22   stock USB
a53mm                    632  34   0   0   0   2  33 -     22
g_dev                    255  12   0   1   1   1   1 -     20   stock GEOM
envelope                  60   0   1   1   0   2   1 -     20   (read)
crepo                    105   0   1   0   1   1   4 -     17   (read)
icc_configuration        224  11   0   0   0   2  19 -     16
hmd_cmd                  350 106   0   0   0   0  39 -     16
hdmi                     373 106   0   0   0   0  37 -     16
gvmlog                   284  51   0   0   0   0  18 -     16
diag                     342  84   0   0   0   0   9 -     16
dbggc_wfdebug            275 132   0   0   0   0  13 -     16
dbggc                    255  43   0   0   0   0  25 -     16
av_control               177  94   0   0   0   0   8 -     16
kmbp                     252   0   3   0   0   0   3 -     15
icc_indicator            252  22   0   0   0   1  12 -     15
sbl_rp                    80   0   0   0   0   2   1 -     14   (read)
luke                    1099  65   0   0   0   1  25 gate  14
sshot                   1089  31   0   0   0   0  24 -     13
rootparam                 82   0   1   0   0   1   2 -     13   (read)
otpctrl                  122   0   1   0   0   1   2 -     13   (read)
bdemu                    687   4   0   0   1   0   3 -     13
```

The scores come from pattern matching on decompiled text and only see what is in the handler body. Handlers with many switch cases and no copies (`hmd_cmd`, `hdmi`, `diag`, `dbggc_wfdebug`) dispatch to per-command functions that have not been decompiled; those callees are where their bugs would be.

## Not read

121 handlers, including the next ones on the list: `cloudsd2`, `bar`, `pup_update`, `npdrm`, `a53io`, `a53mm`, `kmbp`, `bdemu`, `sshot`, `luke`.
