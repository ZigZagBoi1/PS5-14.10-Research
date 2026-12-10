# Sysent presence map (14.10)

A returned value proves the slot exists. `-1` is a positive result: the handler ran and
rejected six zero arguments. A kill proves less than it first appeared to: an absent slot
kills (`173a`, syscall 4095), but so does a present handler that faults or refuses the call -
622 `ipmimgr_call` kills on six zeros, and with the size field at or below `0x40` it dispatches
and writes `0xFFFFFFFF` into the caller's buffer (`1335a`). `55c` is **void** and never showed a
dispatch: it passed `0x100` in that same field, which the entry check rejects with
`0x800E0001` on every call.
So a "kills" row means *not callable with zeros*, and the slot needs a second probe with
plausible arguments before it can be written off. `622` now has that second probe (`1335a`);
the rest of this map does not. See `findings/SYSCALL_ABSENT_VS_LETHAL.md`.

Called with a real pointer instead of six zeros, the same range answers very differently:
507 of 531 slots now have a measured `arg1` row, 346 of them are the shared `nosys` stub and
the rest are real handlers with specific errnos. See `findings/ARG1_CLASSES_BSD_14_10.md`.

Names come from the 13.60 sysent capture (`findings/sysent-names-13.60.csv`) and are labels for
the slot, not proof that 14.10 ships the same handler body. Every presence and return value
below is measured on 14.10 by `tools/syscall_isolation_sweep.py`: six zero `uint64`
arguments, one connection per number.

## Measured slots

<!-- presence-table:start -->
| syscall | 13.60 name | return | status |
|---|---|---|---|
| 1 | `exit` | - | kills |
| 2 | `fork` | `-1` | present |
| 3 | `read` | `0` | present |
| 4 | `write` | `-1` | present |
| 5 | `open` | `-1` | present |
| 6 | `close` | `-1` | present |
| 7 | `wait4` | `-1` | present |
| 8 | `compat.creat` | - | kills |
| 9 | `link` | - | kills |
| 10 | `unlink` | `-1` | present |
| 11 | `obs_execv` | `-1` | present |
| 12 | `chdir` | `-1` | present |
| 13 | `fchdir` | - | kills |
| 14 | `mknod` | - | kills |
| 15 | `chmod` | `-1` | present |
| 16 | `chown` | - | kills |
| 17 | `obs_{` | `-1` | present |
| 18 | `compat4.getfsstat` | - | kills |
| 19 | `compat.lseek` | - | kills |
| 20 | `getpid` | `628` | present |
| 21 | `mount` | - | kills |
| 22 | `unmount` | - | kills |
| 23 | `setuid` | `-1` | present |
| 24 | `getuid` | `1` | present |
| 25 | `geteuid` | `1` | present |
| 26 | `ptrace` | - | kills |
| 27 | `recvmsg` | `-1` | present |
| 28 | `sendmsg` | `-1` | present |
| 29 | `recvfrom` | `-1` | present |
| 30 | `accept` | `-1` | present |
| 31 | `getpeername` | `-1` | present |
| 32 | `getsockname` | `-1` | present |
| 33 | `access` | `-1` | present |
| 34 | `chflags` | `-1` | present |
| 35 | `fchflags` | `-1` | present |
| 36 | `sync` | `0` | present |
| 37 | `kill` | `0` | present |
| 38 | `compat.stat` | - | kills |
| 39 | `getppid` | `54` | present |
| 40 | `compat.lstat` | - | kills |
| 41 | `dup` | `-1` | present |
| 42 | `compat10.pipe` | `22` | present |
| 43 | `getegid` | `1` | present |
| 44 | `profil` | `0` | present |
| 45 | `ktrace` | - | kills |
| 46 | `compat.sigaction` | - | kills |
| 47 | `getgid` | `1` | present |
| 48 | `compat.sigprocmask` | - | kills |
| 49 | `getlogin` | `-1` | present |
| 50 | `setlogin` | `-1` | present |
| 51 | `obs_{` | `-1` | present |
| 52 | `compat.sigpending` | - | kills |
| 53 | `sigaltstack` | `0` | present |
| 54 | `ioctl` | `-1` | present |
| 55 | `reboot` | `-1` | present |
| 56 | `revoke` | `-1` | present |
| 57 | `symlink` | - | kills |
| 58 | `readlink` | - | kills |
| 59 | `execve` | `-1` | present |
| 60 | `umask` | - | kills |
| 61 | `chroot` | - | kills |
| 62 | `compat.fstat` | - | kills |
| 63 | `compat.getkerninfo` | - | kills |
| 64 | `compat.getpagesize` | - | kills |
| 65 | `msync` | `-1` | present |
| 66 | `vfork` | - | kills |
| 67 | `obs_vread` | `-1` | present |
| 68 | `obs_vwrite` | `-1` | present |
| 69 | `sbrk` | - | kills |
| 70 | `sstk` | - | kills |
| 71 | `compat.mmap` | - | kills |
| 72 | `obs_{` | `-1` | present |
| 73 | `munmap` | `-1` | present |
| 74 | `mprotect` | `0` | present |
| 75 | `madvise` | `-1` | present |
| 76 | `obs_vhangup` | `-1` | present |
| 77 | `obs_vlimit` | `-1` | present |
| 78 | `mincore` | `-1` | present |
| 79 | `getgroups` | `1` | present |
| 80 | `setgroups` | `-1` | present |
| 81 | `getpgrp` | - | kills |
| 82 | `setpgid` | - | kills |
| 83 | `setitimer` | `-1` | present |
| 84 | `compat.wait` | - | kills |
| 85 | `swapon` | - | kills |
| 86 | `getitimer` | `-1` | present |
| 87 | `compat.gethostname` | - | kills |
| 88 | `compat.sethostname` | - | kills |
| 89 | `getdtablesize` | `-1` | present |
| 90 | `dup2` | `-1` | present |
| 91 | `#91` | `-1` | present |
| 92 | `fcntl` | `-1` | present |
| 93 | `select` | - | kills |
| 94 | `#94` | `-1` | present |
| 95 | `fsync` | ? | NO_OUTPUT |
| 96 | `setpriority` | `0` | present |
| 97 | `socket` | `-1` | present |
| 98 | `connect` | `-1` | present |
| 99 | `netcontrol` | `-1` | present |
| 100 | `getpriority` | `0` | present |
| 101 | `netabort` | `-1` | present |
| 102 | `netgetsockinfo` | `-1` | present |
| 103 | `compat.sigreturn` | - | kills |
| 104 | `bind` | `-1` | present |
| 105 | `setsockopt` | `-1` | present |
| 106 | `listen` | `-1` | present |
| 107 | `obs_vtimes` | `-1` | present |
| 108 | `compat.sigvec` | - | kills |
| 109 | `compat.sigblock` | - | kills |
| 110 | `compat.sigsetmask` | - | kills |
| 111 | `compat.sigsuspend` | - | kills |
| 112 | `compat.sigstack` | - | kills |
| 113 | `socketex` | `-1` | present |
| 114 | `socketclose` | `-1` | present |
| 115 | `obs_vtrace` | `-1` | present |
| 116 | `gettimeofday` | `0` | present |
| 117 | `getrusage` | `-1` | present |
| 118 | `getsockopt` | `-1` | present |
| 119 | `#119` | `-1` | present |
| 120 | `readv` | `0` | present |
| 121 | `writev` | `-1` | present |
| 122 | `settimeofday` | `-1` | present |
| 123 | `fchown` | - | kills |
| 124 | `fchmod` | `-1` | present |
| 125 | `netgetiflist` | `4` | present |
| 126 | `setreuid` | `-1` | present |
| 127 | `setregid` | `-1` | present |
| 128 | `rename` | `-1` | present |
| 129 | `compat.truncate` | - | kills |
| 130 | `compat.ftruncate` | - | kills |
| 131 | `flock` | `-1` | present |
| 132 | `mkfifo` | - | kills |
| 133 | `sendto` | `-1` | present |
| 134 | `shutdown` | `-1` | present |
| 135 | `socketpair` | `-1` | present |
| 136 | `mkdir` | `-1` | present |
| 137 | `rmdir` | `-1` | present |
| 138 | `utimes` | `-1` | present |
| 139 | `obs_4.2` | `-1` | present |
| 140 | `adjtime` | `0` | present |
| 141 | `kqueueex` | `22` | present |
| 142 | `compat.gethostid` | - | kills |
| 143 | `compat.sethostid` | - | kills |
| 144 | `compat.getrlimit` | - | kills |
| 145 | `compat.setrlimit` | - | kills |
| 146 | `compat.killpg` | - | kills |
| 147 | `setsid` | `-1` | present |
| 148 | `obs_{` | `-1` | present |
| 149 | `compat.quota` | - | kills |
| 150 | `compat.getsockname` | - | kills |
| 151 | `#151` | `-1` | present |
| 152 | `#152` | `-1` | present |
| 153 | `#153` | `-1` | present |
| 154 | `nlm_syscall` | - | kills |
| 155 | `nfssvc` | - | kills |
| 156 | `compat.getdirentries` | - | kills |
| 157 | `compat4.statfs` | - | kills |
| 158 | `compat4.fstatfs` | - | kills |
| 159 | `#159` | `-1` | present |
| 160 | `obs_{` | `-1` | present |
| 161 | `obs_{` | `-1` | present |
| 162 | `compat4.getdomainname` | - | kills |
| 163 | `compat4.setdomainname` | - | kills |
| 164 | `compat4.uname` | - | kills |
| 165 | `sysarch` | `-1` | present |
| 166 | `rtprio` | - | kills |
| 167 | `#167` | `-1` | present |
| 168 | `#168` | `-1` | present |
| 169 | `semsys` | - | kills |
| 170 | `msgsys` | - | kills |
| 171 | `shmsys` | - | kills |
| 172 | `#172` | `-1` | present |
| 173 | `compat6.pread` | `-1` | present |
| 174 | `compat6.pwrite` | `-1` | present |
| 175 | `obs_{` | `-1` | present |
| 176 | `obs_{` | `-1` | present |
| 177 | `#177` | `-1` | present |
| 178 | `#178` | `-1` | present |
| 179 | `#179` | `-1` | present |
| 180 | `#180` | `-1` | present |
| 181 | `setgid` | - | kills |
| 182 | `setegid` | `-1` | present |
| 183 | `seteuid` | `-1` | present |
| 184 | `#184` | `-1` | present |
| 185 | `#185` | `-1` | present |
| 186 | `#186` | `-1` | present |
| 187 | `#187` | `-1` | present |
| 188 | `stat` | `-1` | present |
| 189 | `fstat` | `-1` | present |
| 190 | `lstat` | `-1` | present |
| 191 | `pathconf` | `-1` | present |
| 192 | `fpathconf` | `-1` | present |
| 193 | `#193` | `-1` | present |
| 194 | `getrlimit` | `-1` | present |
| 195 | `setrlimit` | `-1` | present |
| 196 | `getdirentries` | `-1` | present |
| 197 | `compat6.mmap` | `-1` | present |
| 198 | `__syscall` | - | kills |
| 199 | `compat6.lseek` | `-1` | present |
| 200 | `compat6.truncate` | `-1` | present |
| 201 | `compat6.ftruncate` | `-1` | present |
| 202 | `__sysctl` | `-1` | present |
| 203 | `mlock` | `0` | present |
| 204 | `munlock` | `0` | present |
| 205 | `obs_{` | `-1` | present |
| 206 | `futimes` | `0` | present |
| 207 | `getpgid` | - | kills |
| 208 | `#208` | `-1` | present |
| 209 | `poll` | `0` | present |
| 210 | `lkmnosys` | `-1` | present |
| 211 | `lkmnosys` | `-1` | present |
| 212 | `lkmnosys` | `-1` | present |
| 213 | `lkmnosys` | `-1` | present |
| 214 | `lkmnosys` | `-1` | present |
| 215 | `lkmnosys` | `-1` | present |
| 216 | `lkmnosys` | `-1` | present |
| 217 | `lkmnosys` | `-1` | present |
| 218 | `lkmnosys` | `-1` | present |
| 219 | `lkmnosys` | `-1` | present |
| 220 | `compat7.__semctl` | `-1` | present |
| 221 | `semget` | - | kills |
| 222 | `semop` | - | kills |
| 223 | `#223` | `-1` | present |
| 224 | `compat7.msgctl` | `-1` | present |
| 225 | `msgget` | - | kills |
| 226 | `msgsnd` | - | kills |
| 227 | `msgrcv` | - | kills |
| 228 | `shmat` | - | kills |
| 229 | `compat7.shmctl` | `-1` | present |
| 230 | `shmdt` | - | kills |
| 231 | `shmget` | - | kills |
| 232 | `clock_gettime` | `-1` | present |
| 233 | `clock_settime` | `-1` | present |
| 234 | `clock_getres` | `0` | present |
| 235 | `ktimer_create` | `-1` | present |
| 236 | `ktimer_delete` | `-1` | present |
| 237 | `ktimer_settime` | `-1` | present |
| 238 | `ktimer_gettime` | `-1` | present |
| 239 | `ktimer_getoverrun` | `-1` | present |
| 240 | `nanosleep` | `-1` | present |
| 241 | `ffclock_getcounter` | `-1` | present |
| 242 | `ffclock_setestimate` | `-1` | present |
| 243 | `ffclock_getestimate` | `-1` | present |
| 244 | `#244` | `-1` | present |
| 245 | `#245` | `-1` | present |
| 246 | `#246` | `-1` | present |
| 247 | `clock_getcpuclockid2` | `-1` | present |
| 248 | `obs_{` | `-1` | present |
| 249 | `#249` | `-1` | present |
| 250 | `minherit` | - | kills |
| 251 | `rfork` | `-1` | present |
| 252 | `obs_{` | `-1` | present |
| 253 | `issetugid` | `0` | present |
| 254 | `lchown` | - | kills |
| 255 | `aio_read` | - | kills |
| 256 | `aio_write` | - | kills |
| 257 | `obs_{` | `-1` | present |
| 258 | `#258` | `-1` | present |
| 259 | `#259` | `-1` | present |
| 260 | `#260` | `-1` | present |
| 261 | `#261` | `-1` | present |
| 262 | `#262` | `-1` | present |
| 263 | `#263` | `-1` | present |
| 264 | `#264` | `-1` | present |
| 265 | `#265` | `-1` | present |
| 266 | `#266` | `-1` | present |
| 267 | `#267` | `-1` | present |
| 268 | `#268` | `-1` | present |
| 269 | `#269` | `-1` | present |
| 270 | `#270` | `-1` | present |
| 271 | `#271` | `-1` | present |
| 272 | `getdents` | `-1` | present |
| 273 | `#273` | `-1` | present |
| 274 | `lchmod` | - | kills |
| 275 | `netbsd_lchown` | - | kills |
| 276 | `lutimes` | - | kills |
| 277 | `netbsd_msync` | - | kills |
| 278 | `obs_{` | `-1` | present |
| 279 | `obs_{` | `-1` | present |
| 280 | `obs_{` | `-1` | present |
| 281 | `#281` | `-1` | present |
| 282 | `#282` | `-1` | present |
| 283 | `#283` | `-1` | present |
| 284 | `#284` | `-1` | present |
| 285 | `#285` | `-1` | present |
| 286 | `#286` | `-1` | present |
| 287 | `#287` | `-1` | present |
| 288 | `#288` | `-1` | present |
| 289 | `preadv` | `0` | present |
| 290 | `pwritev` | `-1` | present |
| 291 | `#291` | `-1` | present |
| 292 | `#292` | `-1` | present |
| 293 | `#293` | `-1` | present |
| 294 | `#294` | `-1` | present |
| 295 | `#295` | `-1` | present |
| 296 | `#296` | `-1` | present |
| 297 | `compat4.fhstatfs` | - | kills |
| 298 | `obs_{` | `-1` | present |
| 299 | `obs_{` | `-1` | present |
| 300 | `obs_{` | `-1` | present |
| 301 | `obs_{` | `-1` | present |
| 302 | `obs_{` | `-1` | present |
| 303 | `obs_{` | `-1` | present |
| 304 | `kldload` | - | kills |
| 305 | `kldunload` | - | kills |
| 306 | `kldfind` | - | kills |
| 307 | `kldnext` | - | kills |
| 308 | `kldstat` | - | kills |
| 309 | `kldfirstmod` | - | kills |
| 310 | `getsid` | `54` | present |
| 311 | `setresuid` | - | kills |
| 312 | `setresgid` | - | kills |
| 313 | `obs_signanosleep` | `-1` | present |
| 314 | `aio_return` | - | kills |
| 315 | `aio_suspend` | `-1` | present |
| 316 | `aio_cancel` | - | kills |
| 317 | `aio_error` | - | kills |
| 318 | `compat6.aio_read` | `-1` | present |
| 319 | `compat6.aio_write` | `-1` | present |
| 320 | `compat6.lio_listio` | `-1` | present |
| 321 | `yield` | - | kills |
| 322 | `obs_thr_sleep` | `-1` | present |
| 323 | `obs_thr_wakeup` | `-1` | present |
| 324 | `mlockall` | `-1` | present |
| 325 | `munlockall` | `-1` | present |
| 326 | `__getcwd` | - | kills |
| 327 | `sched_setparam` | `-1` | present |
| 328 | `sched_getparam` | `-1` | present |
| 329 | `sched_setscheduler` | `-1` | present |
| 330 | `sched_getscheduler` | `1` | present |
| 331 | `sched_yield` | `0` | present |
| 332 | `sched_get_priority_max` | `-1` | present |
| 333 | `sched_get_priority_min` | `-1` | present |
| 334 | `sched_rr_get_interval` | `-1` | present |
| 335 | `utrace` | - | kills |
| 336 | `compat4.sendfile` | - | kills |
| 337 | `kldsym` | - | kills |
| 338 | `obs_{` | `-1` | present |
| 339 | `nnpfs_syscall` | - | kills |
| 340 | `sigprocmask` | `0` | present |
| 341 | `sigsuspend` | `-1` | present |
| 342 | `compat4.sigaction` | - | kills |
| 343 | `sigpending` | `-1` | present |
| 344 | `compat4.sigreturn` | - | kills |
| 345 | `sigtimedwait` | `-1` | present |
| 346 | `sigwaitinfo` | `-1` | present |
| 347 | `obs_{` | `-1` | present |
| 348 | `obs_{` | `-1` | present |
| 349 | `obs_{` | `-1` | present |
| 350 | `obs_{` | `-1` | present |
| 351 | `obs_{` | `-1` | present |
| 352 | `obs_{` | `-1` | present |
| 353 | `obs_{` | `-1` | present |
| 354 | `obs_{` | `-1` | present |
| 355 | `obs_{` | `-1` | present |
| 356 | `obs_{` | `-1` | present |
| 357 | `obs_{` | `-1` | present |
| 358 | `obs_{` | `-1` | present |
| 359 | `aio_waitcomplete` | - | kills |
| 360 | `getresuid` | - | kills |
| 361 | `getresgid` | - | kills |
| 362 | `kqueue` | `22` | present |
| 363 | `kevent` | `-1` | present |
| 364 | `#364` | `-1` | present |
| 365 | `#365` | `-1` | present |
| 366 | `#366` | `-1` | present |
| 367 | `#367` | `-1` | present |
| 368 | `#368` | `-1` | present |
| 369 | `#369` | `-1` | present |
| 370 | `#370` | `-1` | present |
| 371 | `obs_{` | `-1` | present |
| 372 | `obs_{` | `-1` | present |
| 373 | `obs_{` | `-1` | present |
| 374 | `__setugid` | - | kills |
| 375 | `#375` | `-1` | present |
| 376 | `obs_{` | `-1` | present |
| 377 | `afs3_syscall` | - | kills |
| 378 | `nmount` | - | kills |
| 379 | `mtypeprotect` | `0` | present |
| 380 | `#380` | `-1` | present |
| 381 | `#381` | `-1` | present |
| 382 | `#382` | `-1` | present |
| 383 | `#383` | `-1` | present |
| 384 | `__mac_get_proc` | - | kills |
| 385 | `__mac_set_proc` | - | kills |
| 386 | `__mac_get_fd` | - | kills |
| 387 | `__mac_get_file` | - | kills |
| 388 | `__mac_set_fd` | - | kills |
| 389 | `__mac_set_file` | - | kills |
| 390 | `kenv` | - | kills |
| 391 | `lchflags` | - | kills |
| 392 | `uuidgen` | `-1` | present |
| 393 | `sendfile` | `-1` | present |
| 394 | `mac_syscall` | - | kills |
| 395 | `getfsstat` | - | kills |
| 396 | `statfs` | - | kills |
| 397 | `fstatfs` | `-1` | present |
| 398 | `obs_{` | `-1` | present |
| 399 | `#399` | `-1` | present |
| 400 | `ksem_close` | `-1` | present |
| 401 | `ksem_post` | `-1` | present |
| 402 | `ksem_wait` | `-1` | present |
| 403 | `ksem_trywait` | `-1` | present |
| 404 | `ksem_init` | `-1` | present |
| 405 | `ksem_open` | `-1` | present |
| 406 | `ksem_unlink` | `-1` | present |
| 407 | `ksem_getvalue` | `-1` | present |
| 408 | `ksem_destroy` | `-1` | present |
| 409 | `__mac_get_pid` | - | kills |
| 410 | `__mac_get_link` | - | kills |
| 411 | `__mac_set_link` | - | kills |
| 412 | `obs_{` | `-1` | present |
| 413 | `obs_{` | `-1` | present |
| 414 | `obs_{` | `-1` | present |
| 415 | `__mac_execve` | - | kills |
| 416 | `sigaction` | `-1` | present |
| 417 | `sigreturn` | `-1` | present |
| 418 | `#418` | `-1` | present |
| 419 | `#419` | `-1` | present |
| 420 | `#420` | `-1` | present |
| 421 | `getcontext` | `-1` | present |
| 422 | `setcontext` | `-1` | present |
| 423 | `swapcontext` | `-1` | present |
| 424 | `obs_{` | `-1` | present |
| 425 | `obs_{` | `-1` | present |
| 426 | `obs_{` | `-1` | present |
| 427 | `obs_{` | `-1` | present |
| 428 | `obs_{` | `-1` | present |
| 429 | `sigwait` | `14` | present |
| 431 | `thr_exit` | - | kills |
| 432 | `thr_self` | ? | NO_OUTPUT |
| 433 | `thr_kill` | `-1` | present |
| 434 | `#434` | `-1` | present |
| 435 | `#435` | `-1` | present |
| 436 | `obs_{` | `-1` | present |
| 437 | `obs_{` | `-1` | present |
| 438 | `obs_{` | `-1` | present |
| 439 | `obs_{` | `-1` | present |
| 440 | `#440` | `-1` | present |
| 441 | `ksem_timedwait` | `-1` | present |
| 442 | `thr_suspend` | - | kills |
| 443 | `thr_wake` | `-1` | present |
| 444 | `kldunloadf` | `-1` | present |
| 445 | `obs_{` | `-1` | present |
| 446 | `obs_{` | `-1` | present |
| 447 | `obs_{` | `-1` | present |
| 448 | `obs_{` | `-1` | present |
| 449 | `obs_{` | `-1` | present |
| 450 | `obs_{` | `-1` | present |
| 451 | `obs_{` | `-1` | present |
| 452 | `obs_{` | `-1` | present |
| 453 | `obs_{` | `-1` | present |
| 454 | `_umtx_op` | `-1` | present |
| 455 | `thr_new` | - | kills |
| 456 | `sigqueue` | `-1` | present |
| 457 | `kmq_open` | - | kills |
| 458 | `kmq_setattr` | - | kills |
| 459 | `kmq_timedreceive` | - | kills |
| 460 | `kmq_timedsend` | - | kills |
| 461 | `kmq_notify` | - | kills |
| 462 | `kmq_unlink` | - | kills |
| 463 | `obs_{` | `-1` | present |
| 464 | `thr_set_name` | `-1` | present |
| 465 | `aio_fsync` | - | kills |
| 466 | `rtprio_thread` | `-1` | present |
| 467 | `#467` | `-1` | present |
| 468 | `#468` | `-1` | present |
| 469 | `#469` | `-1` | present |
| 470 | `#470` | `-1` | present |
| 471 | `obs_{` | `-1` | present |
| 472 | `obs_{` | `-1` | present |
| 473 | `obs_{` | `-1` | present |
| 474 | `obs_{` | `-1` | present |
| 475 | `pread` | `0` | present |
| 492 | `obs_{` | `-1` | present |
| 493 | `fstatat` | - | kills |
| 494 | `futimesat` | - | kills |
| 495 | `linkat` | - | kills |
| 496 | `mkdirat` | - | kills |
| 497 | `mkfifoat` | - | kills |
| 498 | `mknodat` | - | kills |
| 499 | `openat` | `-1` | present |
| 500 | `obs_{` | `-1` | present |
| 501 | `renameat` | - | kills |
| 502 | `symlinkat` | - | kills |
| 503 | `unlinkat` | - | kills |
| 504 | `obs_{` | `-1` | present |
| 505 | `gssd_syscall` | - | kills |
| 506 | `obs_{` | `-1` | present |
| 507 | `obs_{` | `-1` | present |
| 508 | `obs_{` | `-1` | present |
| 509 | `obs_{` | `-1` | present |
| 510 | `__semctl` | - | kills |
| 511 | `msgctl` | - | kills |
| 512 | `shmctl` | - | kills |
| 513 | `obs_{` | `-1` | present |
| 514 | `obs_cap_new` | `-1` | present |
| 515 | `__cap_rights_get` | `-1` | present |
| 516 | `cap_enter` | - | kills |
| 517 | `cap_getmode` | - | kills |
| 518 | `obs_{` | - | kills |
| 519 | `pdkill` | - | kills |
| 520 | `pdgetpid` | - | kills |
| 521 | `#521` | `-1` | present |
| 522 | `pselect` | - | kills |
| 523 | `obs_{` | `-1` | present |
| 524 | `obs_{` | `-1` | present |
| 525 | `rctl_get_racct` | - | kills |
| 526 | `rctl_get_rules` | - | kills |
| 527 | `rctl_get_limits` | - | kills |
| 528 | `rctl_add_rule` | - | kills |
| 529 | `rctl_remove_rule` | - | kills |
| 530 | `obs_{` | ? | NO_OUTPUT |
| 538 | `evf_create` | `-1` | present |
| 539 | `evf_delete` | `-1` | present |
| 540 | `evf_open` | `-1` | present |
| 541 | `evf_close` | `-1` | present |
| 542 | `evf_wait` | `-1` | present |
| 543 | `evf_trywait` | `-1` | present |
| 544 | `evf_set` | `-1` | present |
| 545 | `evf_clear` | `-1` | present |
| 546 | `evf_cancel` | `-1` | present |
| 547 | `query_memory_protection` | `-1` | present |
| 548 | `batch_map` | `0` | present |
| 549 | `osem_create` | `-1` | present |
| 550 | `osem_delete` | `-1` | present |
| 551 | `osem_open` | `-1` | present |
| 552 | `osem_close` | `-1` | present |
| 553 | `osem_wait` | `-1` | present |
| 554 | `osem_trywait` | `-1` | present |
| 555 | `osem_post` | `-1` | present |
| 556 | `osem_cancel` | `-1` | present |
| 557 | `namedobj_create` | `-1` | present |
| 558 | `namedobj_delete` | `-1` | present |
| 559 | `set_vm_container` | `-1` | present |
| 560 | `debug_init` | `-1` | present |
| 561 | `suspend_process` | - | kills |
| 562 | `resume_process` | - | kills |
| 563 | `opmc_enable` | `0` | present |
| 564 | `opmc_disable` | `0` | present |
| 565 | `opmc_set_ctl` | `0` | present |
| 566 | `opmc_set_ctr` | `0` | present |
| 567 | `opmc_get_ctr` | `-1` | present |
| 568 | `budget_create` | - | kills |
| 569 | `budget_delete` | - | kills |
| 571 | `budget_set` | - | kills |
| 572 | `virtual_query` | `-1` | present |
| 573 | `mdbg_call` | - | kills |
| 574 | `obs_sblock_create` | `-1` | present |
| 575 | `obs_sblock_delete` | `-1` | present |
| 576 | `obs_sblock_enter` | `-1` | present |
| 577 | `obs_sblock_exit` | `-1` | present |
| 578 | `obs_sblock_xenter` | `-1` | present |
| 579 | `obs_sblock_xexit` | `-1` | present |
| 580 | `obs_eport_create` | `-1` | present |
| 581 | `obs_eport_delete` | `-1` | present |
| 582 | `obs_eport_trigger` | `-1` | present |
| 583 | `obs_eport_open` | `-1` | present |
| 584 | `obs_eport_close` | `-1` | present |
| 585 | `is_in_sandbox` | `1` | present |
| 586 | `dmem_container` | `-1` | present |
| 587 | `get_authinfo` | `-1` | present |
| 588 | `mname` | `-1` | present |
| 589 | `dynlib_dlopen` | - | kills |
| 590 | `dynlib_dlclose` | - | kills |
| 591 | `dynlib_dlsym` | `-1` | present |
| 592 | `dynlib_get_list` | `-1` | present |
| 593 | `dynlib_get_info` | `-1` | present |
| 594 | `dynlib_load_prx` | `-1` | present |
| 595 | `dynlib_unload_prx` | `-1` | present |
| 596 | `dynlib_do_copy_relocations` | `0` | present |
| 597 | `dynlib_prepare_dlclose` | - | kills |
| 598 | `dynlib_get_proc_param` | `-1` | present |
| 599 | `dynlib_process_needed_and_relocate` | `-1` | present |
| 600 | `sandbox_path` | `-1` | present |
| 601 | `mdbg_service` | `-1` | present |
| 602 | `randomized_path` | `0` | present |
| 603 | `rdup` | `-1` | present |
| 604 | `dl_get_metadata` | `-1` | present |
| 605 | `workaround8849` | `-1` | present |
| 606 | `is_development_mode` | `0` | present |
| 607 | `get_self_auth_info` | `-1` | present |
| 608 | `dynlib_get_info_ex` | `-1` | present |
| 609 | `budget_getid` | - | kills |
| 610 | `budget_get_ptype` | `-1` | present |
| 611 | `get_paging_stats_of_all_threads` | `-1` | present |
| 612 | `get_proc_type_info` | `-1` | present |
| 613 | `get_resident_count` | `-1` | present |
| 614 | `prepare_to_suspend_process` | - | kills |
| 615 | `get_resident_fmem_count` | `-1` | present |
| 616 | `thr_get_name` | `-1` | present |
| 617 | `set_gpo` | `0` | present |
| 618 | `get_paging_stats_of_all_objects` | `-1` | present |
| 619 | `test_debug_rwmem` | `-1` | present |
| 620 | `free_stack` | `0` | present |
| 621 | `suspend_system` | - | kills |
| 622 | `ipmimgr_call` | - | kills |
| 623 | `get_gpo` | `-1` | present |
| 624 | `get_vm_map_timestamp` | `3377` | present |
| 625 | `opmc_set_hw` | `-1` | present |
| 626 | `opmc_get_hw` | `-1` | present |
| 627 | `get_cpu_usage_all` | `-1` | present |
| 628 | `mmap_dmem` | `-1` | present |
| 629 | `physhm_open` | `-1` | present |
| 630 | `physhm_unlink` | `-1` | present |
| 631 | `resume_internal_hdd` | - | kills |
| 632 | `thr_suspend_ucontext` | `-1` | present |
| 633 | `thr_resume_ucontext` | `-1` | present |
| 634 | `thr_get_ucontext` | `-1` | present |
| 635 | `thr_set_ucontext` | `-1` | present |
| 636 | `set_timezone_info` | `-1` | present |
| 637 | `set_phys_fmem_limit` | `-1` | present |
| 638 | `utc_to_localtime` | `0` | present |
| 639 | `localtime_to_utc` | `0` | present |
| 640 | `set_uevt` | `0` | present |
| 641 | `get_cpu_usage_proc` | `-1` | present |
| 642 | `get_map_statistics` | `-1` | present |
| 643 | `set_chicken_switches` | `0` | present |
| 644 | `#644` | `-1` | present |
| 645 | `#645` | `-1` | present |
| 646 | `get_kernel_mem_statistics` | `-1` | present |
| 647 | `get_sdk_compiled_version` | `-1` | present |
| 648 | `app_state_change` | `-1` | present |
| 649 | `dynlib_get_obj_member` | `-1` | present |
| 650 | `budget_get_ptype_of_budget` | - | kills |
| 651 | `prepare_to_resume_process` | - | kills |
| 652 | `process_terminate` | `-1` | present |
| 653 | `blockpool_open` | `22` | present |
| 654 | `blockpool_map` | `-1` | present |
| 655 | `blockpool_unmap` | `-1` | present |
| 656 | `dynlib_get_info_for_libdbg` | `-1` | present |
| 657 | `blockpool_batch` | `0` | present |
| 658 | `fdatasync` | `-1` | present |
| 659 | `dynlib_get_list2` | `-1` | present |
| 660 | `dynlib_get_info2` | `-1` | present |
| 662 | `aio_multi_delete` | `-1` | present |
| 663 | `aio_multi_wait` | `-1` | present |
| 664 | `aio_multi_poll` | `-1` | present |
| 665 | `aio_get_data` | - | kills |
| 666 | `aio_multi_cancel` | `-1` | present |
| 667 | `get_bio_usage_all` | `-1` | present |
| 668 | `aio_create` | - | kills |
| 669 | `aio_submit_cmd` | `-1` | present |
| 670 | `aio_init` | `0` | present |
| 677 | `wait6` | - | kills |
| 678 | `cap_rights_limit` | - | kills |
| 679 | `cap_ioctls_limit` | - | kills |
| 680 | `cap_ioctls_get` | - | kills |
| 681 | `cap_fcntls_limit` | - | kills |
| 682 | `cap_fcntls_get` | - | kills |
| 683 | `bindat` | - | kills |
| 684 | `connectat` | - | kills |
| 685 | `chflagsat` | - | kills |
| 686 | `accept4` | - | kills |
| 687 | `pipe2` | - | kills |
| 688 | `aio_mlock` | - | kills |
| 689 | `procctl` | - | kills |
| 690 | `ppoll` | - | kills |
| 691 | `futimens` | - | kills |
| 692 | `utimensat` | - | kills |
| 693 | `numa_getaffinity` | - | kills |
| 694 | `numa_setaffinity` | - | kills |
| 695 | `#695` | - | kills |
| 696 | `#696` | - | kills |
| 697 | `#697` | - | kills |
| 698 | `#698` | - | kills |
| 699 | `#699` | - | kills |
| 700 | `apr_submit` | - | kills |
| 701 | `apr_resolve` | - | kills |
| 702 | `apr_stat` | - | kills |
| 703 | `apr_wait` | - | kills |
| 704 | `apr_ctrl` | - | kills |
| 705 | `get_phys_page_size` | - | kills |
| 706 | `begin_app_mount` | - | kills |
| 707 | `end_app_mount` | - | kills |
<!-- presence-table:end -->

## The table ends at 676 (2026-10-20)

The sweep of 677-734 killed the process on all 31 numbers it reached (677-707) before the
loader needed more than two minutes to come back; every one of them is out of range, in the
same way 4095 is. So the measured sysent ends at 676 on 14.10 and the slots above it do not
exist to be called. Capture:
`details/phase15_native_sent/syscall_isolation_sweep_20261020_200248.txt`.

**Update (2026-10-21, offline):** the recovered kernel text resolves every 677-734 thunk in the 13.60 CSV — 53 real handlers (wait6/cap_*/bindat/connectat/chflagsat/accept4/pipe2/aio_mlock/procctl/ppoll/futimens/utimensat/numa_* at 677-694; apr_* 700-704; get_phys_page_size 705 through trace_ctrl 734), only 695-699 are nosys. The 14.10 kill range 677-707 therefore includes 24 slots that are real read-only or buffer-taking handlers on 13.60. Probe 275a calls the fault-proof members (705, 713, 733, 687, 690) with real arguments; a return value proves the 14.10 table extends past 676, a kill on 705 (zero-arg read) is the strongest table-end signal available.

**Update (2026-11-09, measured):** the kills above 676 were the `nosys` `SIGSYS`
trampoline, not a table end. Probe 1378a installs `SIG_IGN` for signals 5/6/7/8/12/24-26/30/31
(`sigaction(416, 12, handler 1)`) and then calls every number 677-750: **all of them return
`-1` with errno 78 (`ENOSYS`)**, and the control `4095` — a number that cannot have a handler
— returns exactly the same. So the "kills" column for 677+ records the default disposition of
`SIGSYS`, the same artefact corrected for 568/569/589 in `findings/ARG1_CLASSES_14_10.md`. The
conclusion stands (the sysent ends at 676) but the evidence for it is now a positive ENOSYS,
not a death. Capture:
`details/phase35_dead_end_reruns/1378a_sys677_sigign_20261109_132716.txt`. 275a is
consequently unnecessary: a call that answers `ENOSYS` has no handler to prove.

**Confirmation (2026-11-09, second probe):** 1422a repeats the test independently, with all
six arguments pointing at one mapped zero page so that a real handler could not fault on an
argument, and prints the errno text for each number: 676 answers `-1`/`EINVAL` and **677-735
answer `-1`/`ENOSYS(78)`**, matching the controls 568 (nosys) and 4095. Capture:
`details/phase36_realargs/1422a_sysent_tail_errno_20261109_155915.txt`. The same probe also
shows that `596` and `557` return `0x0` and `0x4205` while `get_error_string()` still reports
`ENOSYS` — errno is stale on success, so it is a discriminator only when the return value is
`-1`.

This conflicts with the 13.60 capture, whose table has 735 entries and names 677 `wait6`,
687 `pipe2`, 690 `ppoll`, 705 `get_phys_page_size`, 715 `ioreq`, 725 `mmap2` and 728
`virtual_query_by_pid`. Either 13.60 shipped 58 slots that 14.10 does not, or the capture and
this firmware number their tables differently. Resolving it needs a 14.10 image, which the
repository does not have; until then the names above 676 are recorded as unverified and
unreachable rather than as targets. Five of the 13.60 slots in that tail (695-699) are the
`nosys` stub at `0x265760`, which is what an unimplemented slot looks like in a capture.

## What the names explain

- **561 `suspend_process`, 562 `resume_process`, 568-571 `budget_*` are gone.** Sony removed
  the process-control and budget calls; four of them are consecutive, so the holes are the
  deliberate removal of a family, not damage.
- **563-566 return `0`: `opmc_enable`, `opmc_disable`, `opmc_set_ctl`, `opmc_set_ctr`.**
  Probed in 177b-177d: argument one must be 0, argument two is ignored (enable/disable) or
  range-checked to `{0..4}` (set_ctl/set_ctr), no call keeps state (enable answers `0` on four
  consecutive calls) and none writes a buffer. That is the silent-success stub shape, not a
  reachable MSR path.
- **567 `opmc_get_ctr` returns `-1`** for all 12 argument layouts tried, including buffered and
  size-and-version header shapes, and has never written a byte. The block has no read path.
- **661 `aio_submit`, 665 `aio_get_data`, 668 `aio_create` are absent.** The rest of the AIO
  block exists but rejects every layout (`findings/AIO_RANGE_14_10_EVIDENCE.md`): the context
  they need can only be made by 661, so the range is unreachable by construction.
- Host facilities `307 kldnext`, `308 kldstat`, `337 kldsym`, `570 sysctlbyname` are absent,
  which is why those probes died rather than returning errors.

## Cost model

An absent number kills the whole process, including from a `thr_create` child (176a), but the
game restarts the loader by itself about nine seconds later with a new pid and module base. So
a sweep costs time, not a human: `--wait-for-loader` waits out the recovery and carries on. The
earlier sweeps aborted on the first `CONNECT_FAILED` and never sat long enough to see it.

Captures: `details/phase15_native_sysent/syscall_isolation_sweep_20261020_185359.txt`
(538-560), `..._185415.txt` (561), `..._190003.txt` (562), `..._190202.txt` (568),
`..._190649.txt` (569), `..._190943.txt` (571).
