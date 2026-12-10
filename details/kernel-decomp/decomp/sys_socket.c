// sys_socket @ ffffffff80738910  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong sys_socket(long param_1,int *param_2)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  code *pcVar4;
  long lVar5;
  int iVar6;
  uint uVar7;
  ulong uVar8;
  undefined8 extraout_RDX;
  undefined8 uVar9;
  uint uVar10;
  long *in_GS_OFFSET;
  uint uStack_50;
  int iStack_4c;
  long lStack_48;
  long lStack_40;
  long lStack_38;
  
  lStack_38 = ___stack_chk_guard;
  iVar2 = *param_2;
  uVar7 = param_2[2];
  iVar3 = param_2[4];
  if ((*(byte *)(*in_GS_OFFSET + 0xef) & 1) != 0) {
    func_0xffffffff8064d370(iVar2,uVar7,iVar3);
  }
  uVar9 = 0xb;
  uVar10 = uVar7 >> 0x1b & 4;
  uStack_50 = uVar10;
  if (iVar2 != 1) {
    iVar6 = func_0xffffffff80e63080(*(undefined8 *)(param_1 + 0x140));
    uVar8 = 0x4e;
    if (iVar6 != 0) goto LAB_ffffffff80738aad;
    uVar9 = 6;
  }
  uVar8 = func_0xffffffff8093a850(param_1,&lStack_48,&iStack_4c,0,uVar9,0);
  if ((int)uVar8 == 0) {
    uVar7 = func_0xffffffff807100f0
                      (iVar2,&lStack_40,uVar7 & 0xcfffffff,iVar3,*(undefined8 *)(param_1 + 0x140),
                       param_1);
    uVar8 = (ulong)uVar7;
    if (uVar7 == 0) {
      uVar9 = 2;
      if (iVar2 == 1) {
        uVar9 = 0xf;
      }
      func_0xffffffff8093bd50(lStack_48,uVar10 | 3,uVar9,lStack_40,0xffffffff81cf9ce8);
      lVar5 = lStack_48;
      if (uVar10 != 0) {
        uVar9 = *(undefined8 *)(param_1 + 0x140);
        pcVar4 = *(code **)(*(long *)(lStack_48 + 8) + 0x18);
        if (0x12 < ((ulong)((long)&UNK_ffffffff80470680 + -(long)pcVar4) >> 3 |
                   -(long)pcVar4 << 0x3d)) {
          func_0xffffffff80658740(0xffffffff81d10410,pcVar4,extraout_RDX,uVar9);
        }
        (*pcVar4)(lVar5,0x8004667e,&uStack_50,uVar9,param_1);
      }
      *(int *)(lStack_40 + 0x440) = iStack_4c;
      func_0xffffffff80e63f80
                (lStack_40,*(undefined8 *)(param_1 + 0x140),*(undefined8 *)(param_1 + 8));
      *(long *)(param_1 + 0x408) = (long)iStack_4c;
    }
    else {
      func_0xffffffff8093b870(param_1,lStack_48,iStack_4c);
    }
    LOCK();
    piVar1 = (int *)(lStack_48 + 0x28);
    iVar2 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar2 == 1) {
      func_0xffffffff80939110(lStack_48,param_1);
    }
  }
LAB_ffffffff80738aad:
  if (___stack_chk_guard != lStack_38) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return uVar8;
}

