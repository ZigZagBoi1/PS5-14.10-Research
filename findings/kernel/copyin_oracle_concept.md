# copyin Oracle Concept — 2026-12-07

## The idea
Use `write(pipe_fd, kernel_addr, N)` as a safe kernel address probe.

The write syscall calls `copyin(kernel_addr, kernel_buf, N)` to copy data from userland.
copyin checks if the source address is valid userland. For kernel addresses:
- Standard FreeBSD: copyin returns EFAULT, write returns -1
- **But does it return DIFFERENT error codes for mapped vs unmapped?**

## Why it might work on PS5
PS5 has the HV (hypervisor) with NPT (nested page tables). The copyin implementation
might traverse the guest page tables differently for:
- Mapped supervisor page (present, supervisor-only): guest PTE valid → copyin checks user bit → EFAULT
- Unmapped page (not present): guest PTE invalid → copyin gets #PF → catches it → EFAULT

Both return EFAULT, BUT:
- The kernel's fault handler might set different `td_pcb->pcb_onfault` behavior
- The write syscall might return different errno values (-14 vs something else)
- The timing might differ (NPT violation for mapped pages is slower)

## Implementation
```
for each probe_addr in KASLR_range:
    write(pipe_fd, probe_addr, 1)  → result in rax
    store result to output buffer
```

Then scan the output buffer for ANY result that differs between kernel addresses.
If mapped pages return EFAULT (14) and unmapped pages return ENOMEM (12) or similar:
→ binary search for kernel text base → KASLR defeated

## Advantages
- NO signal handler needed
- NO process death
- Just normal syscalls
- Can probe many addresses per fire (each write is one ROP call)

## Test plan
Probe 10 addresses: 5 known-mapped (near 0xffffffff80210000+slide range) and 
5 known-unmapped (like 0xffffffff70000000). Compare return values.

Since we don't know the slide, start with addresses across the full KASLR range
at 2MB intervals. Any address that returns a DIFFERENT value from the majority
is at a boundary.
