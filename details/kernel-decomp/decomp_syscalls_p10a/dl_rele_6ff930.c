// dl_rele_6ff930 @ ffffffff806ff930  (PS5 kernel 14.22, Ghidra decompilation)


void dl_rele_6ff930(long param_1)

{
  int iVar1;
  
  mtx_lock_flags(param_1 + 0x148,0,0,0);
  iVar1 = *(int *)(param_1 + 0x358) + -1;
  *(int *)(param_1 + 0x358) = iVar1;
  if ((iVar1 == 0 & *(byte *)(param_1 + 0xb1) >> 5) == 1) {
    wakeup(param_1 + 0x358);
  }
  mtx_unlock_flags(param_1 + 0x148,0,0,0);
  return;
}

