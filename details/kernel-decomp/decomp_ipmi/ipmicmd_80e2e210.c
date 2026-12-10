// ipmicmd_80e2e210 @ ffffffff80e2e210  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80e2e210(undefined8 param_1,undefined4 param_2,long *param_3,undefined4 *param_4)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  
  if ((*param_3 != 0xa002431b) || ((int)param_3[1] != 0)) {
    return 0x16;
  }
  lVar2 = pfind(param_2);
  if (lVar2 == 0) {
    uVar3 = 3;
  }
  else {
    iVar1 = FUN_ffffffff80ecc990(lVar2,*param_3);
    if ((iVar1 == 0) && (uVar3 = FUN_ffffffff80ecaf80(param_2,1000000,0), (int)uVar3 != 0)) {
      return uVar3;
    }
    uVar3 = 0;
    *param_4 = 0;
  }
  return uVar3;
}

