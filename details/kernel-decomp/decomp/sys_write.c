// sys_write @ ffffffff806f5590  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong sys_write(undefined8 param_1,undefined4 *param_2)

{
  int *piVar1;
  int iVar2;
  undefined4 uVar3;
  ulong uVar4;
  code *pcVar5;
  ulong uVar6;
  undefined8 uVar7;
  ulong uVar8;
  long *in_GS_OFFSET;
  undefined8 uStack_80;
  ulong uStack_78;
  undefined8 *puStack_70;
  undefined4 uStack_68;
  ulong uStack_58;
  undefined4 uStack_50;
  long lStack_40;
  undefined1 auStack_38 [16];
  long lStack_28;
  
  uVar8 = 0x7fffffff;
  lStack_28 = ___stack_chk_guard;
  uVar4 = *(ulong *)(param_2 + 4);
  if ((_DAT_ffffffff81d0cfa4 == 0) &&
     ((*(byte *)(*(long *)(*(long *)(*in_GS_OFFSET + 8) + 0xa08) + 0xa1) & 1) == 0)) {
    uVar8 = 0x7fffffffffffffff;
  }
  uVar6 = 0x16;
  if (uVar4 <= uVar8) {
    uStack_80 = *(undefined8 *)(param_2 + 2);
    puStack_70 = &uStack_80;
    uStack_68 = 1;
    uStack_50 = 0;
    uVar3 = *param_2;
    uStack_78 = uVar4;
    uStack_58 = uVar4;
    uVar7 = func_0xffffffff804c40c0(0,auStack_38,0x200000000000002,0);
    uVar6 = func_0xffffffff8093bef0(param_1,uVar3,uVar7,&lStack_40);
    if ((int)uVar6 == 0) {
      uVar6 = func_0xffffffff806f5a00(param_1,uVar3,lStack_40,&puStack_70,0xffffffffffffffff,0);
      LOCK();
      piVar1 = (int *)(lStack_40 + 0x28);
      iVar2 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
      if (iVar2 == 1) {
        uVar6 = uVar6 & 0xffffffff;
        func_0xffffffff80939110(lStack_40,param_1);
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

