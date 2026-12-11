# Cross-directory review: copyin and copyout decompilation artifacts

Date: 2026-12-11  
Scope: static text comparison of the committed PS5 kernel 14.22 Ghidra decompilations in
`details/kernel-decomp/`.

This note records corpus consistency and decompiler presentation differences only. It is not an
audit of memory-safety properties, does not validate the original machine code, and does not
establish runtime reachability or behavior on another firmware.

## Files reviewed

### `copyin`

All three artifacts label the function address as `0xffffffff80460eb0`:

| Path | Blob SHA | Presentation notes |
|---|---|---|
| [`decomp/copyin.c`](decomp/copyin.c) | `5ec572183984e939ea49c489b8c27135dc13f956` | Generic Ghidra parameter types; helper labels use the `func_` spelling. |
| [`decomp_ioctl/copyin.c`](decomp_ioctl/copyin.c) | `51d471488514e403a011f81ee389ed9be058a227` | Includes a manual name-basis comment; helper labels use the `FUN_` spelling. |
| [`decomp_ipmi/copyin.c`](decomp_ipmi/copyin.c) | `35f5185a89155db6eae2af363988b47a12e984b8` | No extra name-basis comment; helper labels use the `FUN_` spelling. |

The three listings present the same overall control-flow and data-copy structure in the committed
text. Their different blob hashes therefore should not be treated as evidence of three independent
implementations. The general listing also uses different helper-label spelling from the IOCTL and
IPMI copies.

### `copyout`

Both artifacts label the function address as `0xffffffff80460e00`:

| Path | Blob SHA | Presentation notes |
|---|---|---|
| [`decomp_ioctl/copyout.c`](decomp_ioctl/copyout.c) | `45f19ba405bef6c6839266eda756daab2e527b53` | Includes a manual name-basis comment. |
| [`decomp_ipmi/copyout.c`](decomp_ipmi/copyout.c) | `cb6985c1e5a336eb7ddb91de8827e27187472568` | Does not include that comment. |

The committed listings have matching function structure and statements; the visible difference is
the annotation comment. The separate paths may reflect how the decompilation corpus was collected,
not separate implementations.

## What this comparison supports

- The repeated path names are useful cross-references, but basenames alone are not unique identifiers.
- The function-address comments provide an additional matching key within this 14.22 corpus.
- Ghidra's generated helper names, inferred parameter types, and manual name-basis comments can vary
  between saved artifacts.
- Different blob hashes can result from comments or decompiler presentation differences; they do not,
  by themselves, demonstrate different machine code.

## What this comparison does not support

- It does not prove byte-for-byte identity of the underlying kernel machine code.
- It does not verify the decompiler output against the original firmware binary.
- It does not prove that either function is reachable from a particular console process or firmware.
- It does not identify a vulnerability or imply that either function is unsafe.
- It does not transfer the 14.22 address or conclusions to 14.00, 14.10, or other firmware.

## Reproduction of this review

Fetch the listed files from the same repository revision and compare their contents, retaining the
full repository-relative paths. Do not compare only basenames. For a stronger equivalence claim,
compare the original disassembly or binary function ranges using a legally obtained matching image;
that separate verification has not been performed in this note.

## Related material

- [Kernel decompilation corpus index](README.md)
- [Kernel 14.22 static analysis](../../findings/kernel/kernel_14.22_analysis.md)
- [Research evidence guide](../../findings/RESEARCH_EVIDENCE.md)
