# 14.00 WebKit artifact extraction audit

Date: 2026-12-04 (America/New_York). Purpose: determine whether the files on `M:\PS5` yield a firmware-verified, plaintext 14.00 `libSceNKWebKit.sprx` for offline gadget analysis. No console process, host service, or firmware input was modified.

## Inputs and observations

| Artifact | Size | SHA-256 / observation |
|---|---:|---|
| `M:\PS5\V14.00\PS5UPDATE.PUP` | 1,260,600,832 | `1eb4b18451e0f064fc23b5bd4c95cae7f6489f9ad1148b5dfb0d66452a108ebc`; outer `SLB2` header. REA `open_binary` reported unsupported format. |
| `M:\PS5\V14.00\PS5UPDATE_14.00_decrypted.bin` | 1,260,599,765 | An outer container derivative; the string `libSceNKWebKit` was absent in a full-file search. The filename does not establish plaintext contents. |
| `M:\PS5\V14.00\extracted\dev_ssd0.system_ex_b` | 822,590,464 | `1492b8c04e3de1241f3df2ffa47089c8f53cebf2dd84eebcde81b45d652bdc76`; sampled first-64-KiB entropy ~7.997 bits/byte. A full-file scan found no `ELF`, ZIP local-file, or UFS2 signature and no `libSceNKWebKit` string. These absences are consistent with encrypted or opaque data, not proof of its exact encoding. |
| `M:\PS5\system_ex.zip` | 115,365,935 | `9642bcabc70c87e064ce45260c5c6ddac2ebd709fa60b7637852abd923d81c51`; contains `system_ex/common_ex/lib/libSceNKWebKit.sprx.elf`, declared uncompressed size 60,177,396. All 243 regular members are AES-encrypted (`flag_bits=0x1`, method 99, AES extra strength 3). The WebKit member cannot be read without its password. Its firmware provenance is unknown. REA artifact Evidence `ev_dad978af2b2908e395ec76f8bac3a0175e42a26c1c19012aaed7c6262713fa70` reports the WebKit occurrence as encrypted and its hash unavailable. |
| `M:\PS5\V13.60\libSceNKWebKit.sprx` | 60,161,048 | Existing 13.60 reference; it is not a 14.00 gadget-offset authority. |

The REA `extract_firmware` attempt on `dev_ssd0.system_ex_b` returned `capability_unavailable`: this Windows integration lacks the required Linux Unblob provider. Its requested output directory was not created. This is a tool limitation separate from the apparent opacity of the partition. A local `binwalk` or `unblob` executable was not found; a local 7-Zip executable is present but cannot decrypt the AES ZIP without a password.

The primary [ps5-pup-decrypt README](https://github.com/zecoxao/ps5-pup-decrypt) explicitly lists `system`, `system_ex`, and `wlan` as not decrypted by that tool. Its companion [PUP unpacker source](https://github.com/zecoxao/ps5-pup-unpacker/blob/master/PUP.cpp) labels `ssd0.system_ex_b` as requiring keys. This corroborates the local artifact limit; neither source proves the exact encryption scheme of this particular partition.

## Result

No firmware-verified plaintext 14.00 WebKit module was extracted from the supplied files. The encrypted ZIP is a potentially useful carrier **only if** its password and firmware provenance become available. The 14.00 system partition would require a legitimate decrypted filesystem/module source or the needed decryption material; merely repeating outer PUP extraction will not turn the observed bytes into a WebKit ELF.

## KASLR claim boundary

**Correction from the later test handoff:** the two earlier `sendto=-1` calls were made with a JavaScript bitwise page alignment expression, which truncates the 64-bit address to 32 bits. The later direct test uses `Math.floor((c1 + 0x948) / 0x1000) * 0x1000` and reportedly delivered two 2 KB UDP datagrams with PID 1019. The page immediately below stack_base is therefore readable in that run; calling it a guard page was unsupported. The supplied report describes userland call frames and no verified kernel text pointer in the dump. The raw datagrams were not retained in the beacon history, so their content cannot be independently rechecked here. Identifying a WebKit LOAD gadget still would not itself establish a kernel pointer leak or a working kernel write; “one sendto away” overstates the present evidence.

## Reproducible next inputs

1. Password **and firmware provenance** for `M:\PS5\system_ex.zip`, or a plaintext 14.00 `libSceNKWebKit.sprx` from an authorized source.
2. A same-firmware readable mapping that actually contains a kernel pointer, or a separately validated kernel pointer leak. The guard-page auxv hypothesis should not be retried unchanged.
3. When testing resumes, restart the local host after code edits: the currently running host began at 18:53:03, and its startup snapshot hashes no longer match the current `arw.js`, `payload.js`, `boot.js`, `rop.js`, and 14.00 calibration files. Historical runs after those edits cannot be assigned to the startup snapshot alone.
