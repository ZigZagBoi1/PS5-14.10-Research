// sys_setsockopt @ ffffffff8073bb50  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong sys_setsockopt(undefined8 param_1,undefined4 *param_2)

{
  int *piVar1;
  int iVar2;
  undefined4 uVar3;
  long lVar4;
  code *pcVar5;
  ulong uVar6;
  undefined8 uVar7;
  ulong uVar8;
  long *in_GS_OFFSET;
  undefined4 uStack_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  long lStack_58;
  ulong uStack_50;
  undefined8 uStack_48;
  undefined8 *puStack_40;
  undefined1 auStack_38 [16];
  long lStack_28;
  
  lStack_28 = ___stack_chk_guard;
  uVar6 = 0xe;
  uVar8 = (ulong)(uint)param_2[8];
  lVar4 = *(long *)(param_2 + 6);
  if (lVar4 != 0 || uVar8 == 0) {
    if ((int)param_2[8] < 0) {
      uVar6 = 0x16;
    }
    else {
      uVar3 = *param_2;
      uStack_64 = param_2[2];
      uStack_60 = param_2[4];
      uStack_68 = 1;
      lStack_58 = lVar4;
      uStack_50 = uVar8;
      uStack_48 = param_1;
      if ((*(byte *)(*in_GS_OFFSET + 0xef) & 1) != 0) {
        func_0xffffffff8064cf30(uVar3);
      }
      uVar7 = func_0xffffffff804c40c0(0,auStack_38,0x200002000000000,0);
      uVar6 = func_0xffffffff807387d0(param_1,uVar3,uVar7,&puStack_40,0,0);
      if ((int)uVar6 == 0) {
        uVar6 = func_0xffffffff80714130(*puStack_40,&uStack_68,param_1);
        LOCK();
        piVar1 = (int *)(puStack_40 + 5);
        iVar2 = *piVar1;
        *piVar1 = *piVar1 + -1;
        UNLOCK();
        if (iVar2 == 1) {
          uVar6 = uVar6 & 0xffffffff;
          func_0xffffffff80939110(puStack_40,param_1);
        }
      }
    }
  }
  if (___stack_chk_guard != lStack_28) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  return uVar6;
}

