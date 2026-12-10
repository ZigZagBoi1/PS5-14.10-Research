// app_c083d0 @ ffffffff80c083d0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (weak) | other evidence: audit_arg_envv (FreeBSD weak:
   10.0:audit_arg_envv[calls:1]) */

undefined8 app_c083d0(long param_1,undefined4 *param_2)

{
  undefined8 uVar1;
  
  uVar1 = 2;
  if (((param_1 != 0) && (*(long *)(param_1 + 0x578) != 0)) &&
     (uVar1 = 0, param_2 != (undefined4 *)0x0)) {
    *param_2 = *(undefined4 *)(*(long *)(param_1 + 0x578) + 0x128);
  }
  return uVar1;
}

