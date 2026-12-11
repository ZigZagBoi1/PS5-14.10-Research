# Kernel decompilation corpus index

Purpose: provide a navigation and provenance aid for the decompiled C files in this directory.
This index is a static inventory only. It does not claim that a decompilation is equivalent to
original source, that a function is reachable on a given firmware, or that any security property
has been demonstrated.

## Inventory snapshot

Snapshot date: 2026-12-11, from the repository's `master` Git tree.

There are **417 `.c` files** in `details/kernel-decomp/`, distributed as follows:

| Subdirectory | `.c` files | Navigation |
|---|---:|---|
| `decomp/` | 49 | [Browse](decomp/) |
| `decomp_ioctl/` | 145 | [Browse](decomp_ioctl/) |
| `decomp_ipmi/` | 130 | [Browse](decomp_ipmi/) |
| `decomp_reach/` | 23 | [Browse](decomp_reach/) |
| `decomp_syscalls_new/` | 14 | [Browse](decomp_syscalls_new/) |
| `decomp_syscalls_p10a/` | 39 | [Browse](decomp_syscalls_p10a/) |
| `decomp_syscalls_p10b/` | 17 | [Browse](decomp_syscalls_p10b/) |
| **Total** | **417** | |

The file count matches the README's stated corpus size. It should be read as a count of C
decompilation files, not as an independently verified count of unique functions.

## Directory guide

- `decomp/` contains general kernel helper decompilations. Examples include `bcopy.c`,
  `bzero.c`, `copyin.c`, `free.c`, and `malloc.c`.
- `decomp_ioctl/` contains the IOCTL-focused group (145 files, as described in the main README).
- `decomp_ipmi/` contains the IPMI-focused group (130 files, as described in the main README).
- `decomp_reach/` is the reachability-labelled group.
- `decomp_syscalls_new/`, `decomp_syscalls_p10a/`, and `decomp_syscalls_p10b/` are syscall-labelled
  groups. The suffixes are preserved from the repository; this index does not infer firmware
  coverage from those names alone.

## Repeated names are not a reliable identity key

The 417 files have **398 distinct basenames**. Twelve basenames occur in more than one
subdirectory:

`bcopy.c`, `bzero.c`, `copyin.c`, `free.c`, `malloc.c`,
`mtx_lock_flags.c`, `mtx_unlock_flags.c`, `printf.c`, `copyinstr.c`,
`copyout.c`, `ucred_caps0_bit62.c`, and `cred_811f80.c`.

Do not assume same-name files are byte-identical or interchangeable. In this snapshot, the
`ucred_caps0_bit62.c` files in `decomp_ioctl/` and `decomp_reach/` are byte-identical, as are
the `cred_811f80.c` files in `decomp_syscalls_new/` and `decomp_syscalls_p10a/`.
The other repeated basenames have different Git blob contents and should be compared in context
before anyone consolidates or replaces them.

## Small example: the three `bzero.c` artifacts

These paths all label the function address as `0xffffffff80460c20`:

- [`decomp/bzero.c`](decomp/bzero.c)
- [`decomp_ioctl/bzero.c`](decomp_ioctl/bzero.c)
- [`decomp_ipmi/bzero.c`](decomp_ipmi/bzero.c)

All three show a zero-fill operation using 8-byte chunks followed by a byte tail. Their parameter
annotations and decompiler naming differ: the general file uses generic Ghidra types, while the
IOCTL/IPMI variants render the parameters as `void *` and `size_t`. This is a useful example of
why file path, address comment, and decompiler presentation should all be retained when comparing
artifacts. It is not evidence that the three files represent three separate implementations.

## Reading and citation cautions

1. Treat these files as decompiler output, not original source code.
2. A name such as `copyin` or `free` is a label; inspect the header comments and surrounding
   project evidence before treating the name as authoritative.
3. A static function listing does not establish runtime reachability, a vulnerability, exploitability,
   or behavior on another firmware.
4. Keep firmware/version context attached to every observation. Do not transfer an address or
   conclusion to another firmware without independent supporting evidence.
5. When reporting a finding, cite the exact file path and relevant evidence document, and label
   measured, inferred, source-derived, and reported claims distinctly.

## Machine-readable manifest

The complete snapshot is available as [`MANIFEST.csv`](MANIFEST.csv). Each row records the
repository-relative path, group, filename, byte size, and Git blob object ID for one C file.
The manifest contains 417 data rows in this snapshot.

## Validate the manifest

From the repository root, run the standard-library-only validator:

```bash
python tools/verify_kernel_decomp_manifest.py
```

The validator checks the CSV schema, allowed directory groups, path/filename consistency,
duplicate paths, non-negative file sizes, and Git blob ID formatting. It does not download blobs
or prove that the listed file contents are authentic; the manifest is a snapshot of Git tree
metadata.

## Related project documentation

- [Project README](../../README.md)
- [Contributing guide](../../CONTRIBUTING.md)
- [Research evidence and ledger guide](../../findings/RESEARCH_EVIDENCE.md)
- [Kernel analysis index](../../findings/kernel/)
- [copyin/copyout cross-directory review](COPYIN_COPYOUT_CROSS_DIRECTORY_REVIEW.md)
