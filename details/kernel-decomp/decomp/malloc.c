// malloc @ ffffffff80e34bd0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long malloc(ulong param_1,long param_2,uint param_3)

{
  byte bVar1;
  int iVar2;
  int *piVar3;
  code *pcVar4;
  byte bVar5;
  byte bVar6;
  long lVar7;
  long lVar8;
  uint uVar9;
  long lVar10;
  long *plVar11;
  uint uVar12;
  ulong uVar13;
  undefined8 *in_GS_OFFSET;
  ulong uStack_38;
  
  if ((param_3 & 2) != 0) {
    func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff8155041e,0);
  }
  bVar5 = 1;
  uVar12 = param_3 | 0x100;
  if (param_1 != 0) {
    uVar12 = param_3;
  }
  if ((short)uVar12 < 0) {
    bVar5 = func_0xffffffff8081fc70(10);
    bVar5 = bVar5 ^ 1;
  }
  if (_DAT_ffffffff82e3c8f0 < param_1) {
    uVar13 = param_1 + 0x3fff & 0xffffffffffffc000;
    if (uVar13 < param_1) {
      return 0;
    }
    lVar7 = func_0xffffffff80646ed0(uVar13,param_3);
    if (lVar7 != 0) {
      func_0xffffffff808aeab0();
      piVar3 = *(int **)(param_2 + 0x18);
      if (bVar5 == 0) {
        uVar12 = *(uint *)((long)in_GS_OFFSET + 0x34);
        lVar10 = 0x1010;
      }
      else {
        uVar12 = *(uint *)((long)in_GS_OFFSET + 0x34);
        lVar10 = 0x10;
      }
      lVar8 = (ulong)uVar12 * 0x40;
      plVar11 = (long *)((long)piVar3 + lVar8 + lVar10);
      *plVar11 = *plVar11 + uVar13;
      plVar11 = (long *)((long)piVar3 + lVar8 + 0x10 + lVar10);
      *plVar11 = *plVar11 + 1;
      pcVar4 = _DAT_ffffffff8400b458;
      if ((_DAT_ffffffff8400b458 != (code *)0x0) && (iVar2 = *piVar3, iVar2 != 0)) {
        lVar10 = (long)piVar3 + lVar8 + lVar10;
        if (_DAT_ffffffff8400b458 != (code *)&UNK_ffffffff80475a60) {
          func_0xffffffff80658740(0xffffffff82e3cac0,_DAT_ffffffff8400b458,piVar3,lVar10);
        }
        (*pcVar4)(iVar2,param_2,piVar3,lVar10,uVar13,0xffffffffffffffff);
      }
      func_0xffffffff808aead0();
      return lVar7;
    }
    lVar10 = 0;
  }
  else {
    lVar7 = *(long *)(param_2 + 0x18);
    bVar1 = *(byte *)(param_1 - 0x7bff4ba0);
    bVar6 = func_0xffffffff8081fc70(10);
    uStack_38 = 0;
    lVar10 = 0x20;
    if ((short)uVar12 < 0) {
      lVar10 = (ulong)bVar6 * 8 + 0x20;
    }
    lVar7 = *(long *)(lVar10 + -0x7d1c3c70 + (ulong)((uint)bVar1 * 0x30) +
                     (ulong)*(byte *)(lVar7 + 8) * 8);
    lVar10 = func_0xffffffff806446e0(lVar7,0,uVar12 & 0xffff7fff);
    if (lVar10 != 0) {
      uStack_38 = (ulong)*(uint *)(lVar7 + 0xcc);
    }
    func_0xffffffff808aeab0();
    piVar3 = *(int **)(param_2 + 0x18);
    if (bVar5 == 0) {
      uVar9 = *(uint *)((long)in_GS_OFFSET + 0x34);
      lVar7 = 0x1010;
    }
    else {
      uVar9 = *(uint *)((long)in_GS_OFFSET + 0x34);
      lVar7 = 0x10;
    }
    plVar11 = (long *)((long)piVar3 + (ulong)uVar9 * 0x40 + lVar7);
    if (uStack_38 != 0) {
      *plVar11 = *plVar11 + uStack_38;
      plVar11[2] = plVar11[2] + 1;
    }
    plVar11[4] = plVar11[4] | (long)(1 << (bVar1 & 0x1f));
    pcVar4 = _DAT_ffffffff8400b458;
    if ((_DAT_ffffffff8400b458 != (code *)0x0) && (iVar2 = *piVar3, iVar2 != 0)) {
      if (_DAT_ffffffff8400b458 != (code *)&UNK_ffffffff80475a60) {
        func_0xffffffff80658740(0xffffffff82e3cac0,_DAT_ffffffff8400b458);
      }
      (*pcVar4)(iVar2,param_2,piVar3,plVar11,uStack_38,bVar1);
    }
    func_0xffffffff808aead0();
  }
  if ((uVar12 & 2) != 0) {
    return lVar10;
  }
  if (lVar10 == 0) {
    return 0;
  }
  return lVar10;
}

