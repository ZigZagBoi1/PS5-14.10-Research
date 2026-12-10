// ipmicmd_80e2d520 @ ffffffff80e2d520  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80e2d520(undefined8 param_1,int param_2,undefined8 *param_3,undefined4 *param_4)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  
  FUN_ffffffff80e78770(&allproc_lock,0,0,0);
  lVar2 = *(long *)(DAT_ffffffff837c9e38 + ((long)param_2 & DAT_ffffffff837c9e30) * 8);
  while( true ) {
    if (lVar2 == 0) {
      FUN_ffffffff80e79700(&allproc_lock,0,0);
      return 3;
    }
    if (*(int *)(lVar2 + 0xbc) == param_2) break;
    lVar2 = *(long *)(lVar2 + 0xc0);
  }
  mtx_lock_flags(lVar2 + 0x148,0,0,0);
  iVar1 = *(int *)(lVar2 + 0xb8);
  mtx_unlock_flags(lVar2 + 0x148,0,0,0);
  FUN_ffffffff80e79700(&allproc_lock,0,0);
  if (iVar1 == 0) {
    return 3;
  }
  uVar3 = FUN_ffffffff80e2d610(param_2,*param_3);
  if ((int)uVar3 == 0) {
    *param_4 = 0;
    return 0;
  }
  return uVar3;
}

