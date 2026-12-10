// sys_getsockopt @ ffffffff8073bc60  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong sys_getsockopt(undefined8 param_1,undefined4 *param_2)

{
  int *piVar1;
  int iVar2;
  code *pcVar3;
  undefined4 uVar4;
  ulong uVar5;
  undefined8 uVar6;
  undefined4 uVar7;
  long lVar8;
  undefined4 uVar9;
  long *in_GS_OFFSET;
  uint auStack_74 [3];
  undefined4 uStack_68;
  long lStack_60;
  ulong uStack_58;
  undefined8 uStack_50;
  undefined8 *puStack_48;
  undefined1 auStack_40 [16];
  long lStack_30;
  
  lStack_30 = ___stack_chk_guard;
  if (*(long *)(param_2 + 6) == 0) {
    uVar9 = *param_2;
    uVar4 = param_2[2];
    uVar7 = param_2[4];
LAB_ffffffff8073bceb:
    auStack_74[0] = 0;
    lVar8 = 0;
    uVar5 = 0;
  }
  else {
    uVar6 = *(undefined8 *)(param_2 + 8);
    func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff815cf09b,0);
    uVar5 = copyin(uVar6,auStack_74,4);
    if ((int)uVar5 != 0) goto LAB_ffffffff8073bdc7;
    lVar8 = *(long *)(param_2 + 6);
    uVar9 = *param_2;
    uVar4 = param_2[2];
    uVar7 = param_2[4];
    if (lVar8 == 0) goto LAB_ffffffff8073bceb;
    uVar5 = (ulong)auStack_74[0];
    if ((int)auStack_74[0] < 0) {
      uVar5 = 0x16;
      goto LAB_ffffffff8073bdc7;
    }
  }
  uStack_68 = uVar7;
  auStack_74[1] = 0;
  auStack_74[2] = uVar4;
  lStack_60 = lVar8;
  uStack_58 = uVar5;
  uStack_50 = param_1;
  if ((*(byte *)(*in_GS_OFFSET + 0xef) & 1) != 0) {
    func_0xffffffff8064cf30(uVar9);
  }
  uVar6 = func_0xffffffff804c40c0(0,auStack_40,0x200000400000000,0);
  uVar5 = func_0xffffffff807387d0(param_1,uVar9,uVar6,&puStack_48,0,0);
  if ((int)uVar5 == 0) {
    uVar5 = func_0xffffffff807150d0(*puStack_48,auStack_74 + 1);
    auStack_74[0] = (uint)uStack_58;
    LOCK();
    piVar1 = (int *)(puStack_48 + 5);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar2 == 1) {
      uVar5 = uVar5 & 0xffffffff;
      func_0xffffffff80939110(puStack_48,param_1);
    }
    if ((int)uVar5 == 0) {
      uVar6 = *(undefined8 *)(param_2 + 8);
      func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff8158597b,0);
      uVar5 = func_0xffffffff80460e00(auStack_74,uVar6,4);
    }
  }
LAB_ffffffff8073bdc7:
  if (___stack_chk_guard != lStack_30) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar5;
}

