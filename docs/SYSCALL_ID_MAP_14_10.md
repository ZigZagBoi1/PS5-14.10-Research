# Syscall id map: numbers that cost runs when read as names

Three probe verdicts in this repository were wrong because a raw syscall number
was written without checking which call it is. Each looked like a kernel refusal
and each was a malformed request:

| written | actually is | was read as | evidence |
|---|---|---|---|
| `0x86` (134) | `shutdown` | `recvfrom` | p941/`NETF` returned -1 on every drain; the real `recvfrom` is `0x1d` and the same test then returned 4 bytes (`NETG`) |
| `0x27` (39) | `recvmsg` | `nanosleep` | "sleeps" returned -1 immediately; `nanosleep` is `0xf0` and a 300 ms timespec is `{0, 0x11e1a300}` |
| `0x8e` (142) | `sigprocmask` on this ABI | `getpeername` | `getpeername` is `0x1f` |

The general lesson: a negative syscall result is only evidence about the kernel
when the request itself was well formed. Before recording a refusal, run the
number through `tools/resolve_syscall.py` and name it.

## BSD base (FreeBSD 11.1 amd64)

| id | name | id | name |
|---|---|---|---|
| 0x03 | read | 0x5f | fsync |
| 0x04 | write | 0x61 | socket |
| 0x05 | open | 0x62 | connect |
| 0x06 | close | 0x68 | bind |
| 0x0a | unlink | 0x69 | setsockopt |
| 0x0f | chmod | 0x6a | listen |
| 0x14 | getpid | 0x76 | getsockopt |
| 0x17 | setuid | 0x7d | netgetiflist |
| 0x18 | getuid | 0x80 | rename |
| 0x1b | recvmsg | 0x85 | sendto |
| 0x1c | sendmsg | 0x86 | shutdown |
| 0x1d | recvfrom | 0x87 | socketpair |
| 0x1e | accept | 0x88 | mkdir |
| 0x1f | getpeername | 0x89 | rmdir |
| 0x20 | getsockname | 0xbc | stat |
| 0x25 | kill | 0xbd | fstat |
| 0x2a | pipe | 0xca | sysctl |
| 0x36 | ioctl | 0xf0 | nanosleep |
| 0x49 | munmap | 0x110 | getdents |
| 0x4a | mprotect | 0x14b | sched_yield |
| 0x5a | dup2 | 0x1a0 | sigaction |
| 0x5c | fcntl | 0x1af | thr_exit |
| 0x5d | select | 0x1b0 | thr_self |
| 0x1c6 | umtx_op | 0x1c7 | thr_new |
| 0x1d2 | rtprio_thread | 0x1dd | mmap |
| 0x1de | lseek | 0x1e0 | ftruncate |
| 0x1e7 | cpuset_getaffinity | 0x1e8 | cpuset_setaffinity |

## Sony extension (measured on 14.10)

| id | name | id | name |
|---|---|---|---|
| 0x21a | evf_create | 0x221 | evf_clear |
| 0x21d | evf_close | 0x225 | osem_create |
| 0x226 | osem_delete | 0x227 | osem_open |
| 0x228 | osem_close | 0x229 | osem_wait |
| 0x22a | osem_poll | 0x22b | osem_post |
| 0x22c | osem_cancel | | |

The osem family was pinned by measurement: `osem_create(name,0,0,1)` returns id
`0x9f`, `osem_delete(0x9f)` returns 0 and the next create returns `0x209f`
(generation bits). `osem_wait` is `0x229`; a probe that used `0x227` there was
calling `osem_open` and produced a phantom hang that took a day to explain.

## Tool

```
python tools/resolve_syscall.py 0x86 0x1d 27 recvfrom
python tools/resolve_syscall.py --list
python tools/resolve_syscall.py --grep sock
```
