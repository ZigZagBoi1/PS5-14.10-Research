// mdbg_eccfe0 @ ffffffff80eccfe0  (PS5 kernel 14.22, Ghidra decompilation)


int mdbg_eccfe0(long param_1,ulong param_2)

{
  code *pcVar1;
  int iVar2;
  
  mtx_lock_flags(*(long *)(param_1 + 8) + 0x148,0,0,0);
  iVar2 = FUN_ffffffff80eccd70(param_1,param_2);
  pcVar1 = DAT_ffffffff837eb0c0;
  if (iVar2 == 0) {
    if ((*(byte *)(param_1 + 0x529) & 1) == 0) {
      if (DAT_ffffffff837eb0c0 != (code *)&LAB_ffffffff80474980) {
        acl_free(&DAT_ffffffff82e44c80,DAT_ffffffff837eb0c0);
      }
      param_2 = (ulong)*(uint *)(*(long *)(param_1 + 8) + 0x36c);
    }
    else {
      if (DAT_ffffffff837eb0c0 != (code *)&LAB_ffffffff80474980) {
        acl_free(&DAT_ffffffff82e44c60,DAT_ffffffff837eb0c0);
      }
      param_2 = param_2 & 0xffffffff;
    }
    (*pcVar1)(param_1,param_2,0,1);
  }
  else {
    mtx_unlock_flags(*(long *)(param_1 + 8) + 0x148,0,0,0);
  }
  return iVar2;
}

