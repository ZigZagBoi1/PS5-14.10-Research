// dl_hold_6ff630 @ ffffffff806ff630  (PS5 kernel 14.22, Ghidra decompilation)


long dl_hold_6ff630(long param_1,undefined4 param_2,undefined4 *param_3)

{
  uint uVar1;
  int iVar2;
  long lVar3;
  long *in_GS_OFFSET;
  
  *param_3 = 0;
  lVar3 = pfind(param_2);
  if (lVar3 != 0) {
    if ((((*in_GS_OFFSET != 0) &&
         (iVar2 = FUN_ffffffff80811730(*(undefined8 *)(param_1 + 0x140)), iVar2 != 0)) ||
        (iVar2 = cred_811f80(*(undefined8 *)(lVar3 + 0x40)), iVar2 != 0)) &&
       ((uVar1 = *(uint *)(lVar3 + 0xb0), (uVar1 & 0x4000000) == 0 && ((uVar1 & 0x2000) == 0)))) {
      *(int *)(lVar3 + 0x358) = *(int *)(lVar3 + 0x358) + 1;
      if ((uVar1 & 0x10000000) == 0) {
        faultin(lVar3);
      }
      mtx_unlock_flags(lVar3 + 0x148,0,0,0);
      return lVar3;
    }
    mtx_unlock_flags(lVar3 + 0x148,0,0,0);
  }
  *param_3 = 3;
  return 0;
}

