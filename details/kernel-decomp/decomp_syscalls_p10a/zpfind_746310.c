// zpfind_746310 @ ffffffff80746310  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (weak) | other evidence: zpfind (FreeBSD weak: 10.0:zpfind[calls:1]) |
   source: sys/freebsd/sys/kern/kern_proc.c (inferred from neighbours) */

undefined8 * zpfind_746310(int param_1)

{
  undefined8 *puVar1;
  
  sx_slock(&allproc_lock,0,0,0);
  puVar1 = &DAT_ffffffff837c9e28;
  do {
    puVar1 = (undefined8 *)*puVar1;
    if (puVar1 == (undefined8 *)0x0) goto LAB_ffffffff80746363;
  } while (*(int *)((long)puVar1 + 0xbc) != param_1);
  mtx_lock_flags(puVar1 + 0x29,0,0,0);
LAB_ffffffff80746363:
  sx_sunlock(&allproc_lock,0,0);
  return puVar1;
}

