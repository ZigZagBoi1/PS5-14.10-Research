// cred_811f80 @ ffffffff80811f80  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 cred_811f80(long param_1)

{
  int iVar1;
  
  if ((*(ulong *)(param_1 + 0x80) & 0x1000000) == 0) {
    if ((*(ulong *)(param_1 + 0x80) & 0x2000000) != 0) {
      return 1;
    }
    iVar1 = FUN_ffffffff807ae070();
    if (iVar1 == 1) {
      return 1;
    }
    if ((*(byte *)(param_1 + 0x83) & 1) == 0) {
      return 0;
    }
  }
  iVar1 = FUN_ffffffff807ae150();
  if (iVar1 == 1) {
    return 1;
  }
  return 0;
}

