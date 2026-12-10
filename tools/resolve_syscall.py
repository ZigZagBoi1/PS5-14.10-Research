#!/usr/bin/env python3
"""Resolve PS5 (FreeBSD 11.1 amd64) syscall numbers to names and back.

    python tools/resolve_syscall.py 0x86 0x1d 27
    python tools/resolve_syscall.py --list
    python tools/resolve_syscall.py --grep recv

The map is the one documented in findings/SYSCALL_ID_MAP_14_10.md. It exists because
three probe outcomes in this repository were misread after a raw syscall id was
written without its name: 0x86 (shutdown) recorded as recvfrom, 0x27 (recvmsg)
recorded as nanosleep, and 0x8e recorded as getpeername (the real id is 0x1f).
An id is only durable when it is also a name.
"""
import sys

BSD = {
    0x03: "read", 0x04: "write", 0x05: "open", 0x06: "close", 0x0A: "unlink",
    0x0F: "chmod", 0x14: "getpid", 0x17: "setuid", 0x18: "getuid",
    0x1B: "recvmsg", 0x1C: "sendmsg", 0x1D: "recvfrom", 0x1E: "accept",
    0x1F: "getpeername", 0x20: "getsockname", 0x25: "kill", 0x2A: "pipe",
    0x36: "ioctl", 0x49: "munmap", 0x4A: "mprotect", 0x5A: "dup2",
    0x5C: "fcntl", 0x5D: "select", 0x5F: "fsync", 0x61: "socket",
    0x62: "connect", 0x68: "bind", 0x69: "setsockopt", 0x6A: "listen",
    0x76: "getsockopt", 0x7D: "netgetiflist", 0x80: "rename", 0x85: "sendto",
    0x86: "shutdown", 0x87: "socketpair", 0x88: "mkdir", 0x89: "rmdir",
    0xBC: "stat", 0xBD: "fstat", 0xCA: "sysctl", 0xF0: "nanosleep",
    0x110: "getdents", 0x14B: "sched_yield", 0x1A0: "sigaction",
    0x1AF: "thr_exit", 0x1B0: "thr_self", 0x1C6: "umtx_op", 0x1C7: "thr_new",
    0x1D2: "rtprio_thread", 0x1DD: "mmap", 0x1DE: "lseek", 0x1E0: "ftruncate",
    0x1E7: "cpuset_getaffinity", 0x1E8: "cpuset_setaffinity",
}
# Sony extension numbers measured on this firmware generation; see
# details/INDEX.md rows p926/p927 (osem family) and the 532-676 handler audit.
SONY = {
    0x21A: "evf_create", 0x21D: "evf_close", 0x221: "evf_clear",
    0x225: "osem_create", 0x226: "osem_delete", 0x227: "osem_open",
    0x228: "osem_close", 0x229: "osem_wait", 0x22A: "osem_poll",
    0x22B: "osem_post", 0x22C: "osem_cancel",
}
MAP = {**BSD, **SONY}
BYNAME = {v: k for k, v in MAP.items()}


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv[0] == "--list":
        for k in sorted(MAP):
            print(f"0x{k:03x} {k:4d}  {MAP[k]}")
        return 0
    if argv[0] == "--grep":
        pat = argv[1].lower()
        for k in sorted(MAP):
            if pat in MAP[k].lower():
                print(f"0x{k:03x} {k:4d}  {MAP[k]}")
        return 0
    rc = 0
    for a in argv:
        if a.lower() in BYNAME:
            print(f"{a} = 0x{BYNAME[a.lower()]:x} ({BYNAME[a.lower()]})")
            continue
        try:
            v = int(a, 0)
        except ValueError:
            print(f"{a}: not a number and not a known name")
            rc = 1
            continue
        name = MAP.get(v)
        print(f"0x{v:x} ({v}) = {name if name else 'UNKNOWN'}")
        rc = rc or (0 if name else 1)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
