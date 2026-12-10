// malloc @ ffffffff80e34bd0  (PS5 kernel 14.22, Ghidra decompilation)


void * malloc(size_t __size)

{
  byte bVar1;
  int iVar2;
  int *piVar3;
  code *pcVar4;
  byte bVar5;
  byte bVar6;
  void *pvVar7;
  long lVar8;
  uint uVar9;
  long lVar10;
  long *plVar11;
  uint in_EDX;
  long in_RSI;
  uint uVar12;
  ulong uVar13;
  undefined8 *in_GS_OFFSET;
  ulong local_38;
  
  if ((in_EDX & 2) != 0) {
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"malloc(M_WAITOK)",0);
  }
  bVar5 = 1;
  uVar12 = in_EDX | 0x100;
  if (__size != 0) {
    uVar12 = in_EDX;
  }
  if ((short)uVar12 < 0) {
    bVar5 = FUN_ffffffff8081fc70(10);
    bVar5 = bVar5 ^ 1;
  }
  if (DAT_ffffffff82e3c8f0 < __size) {
    uVar13 = __size + 0x3fff & 0xffffffffffffc000;
    if (uVar13 < __size) {
      return (void *)0x0;
    }
    pvVar7 = (void *)FUN_ffffffff80646ed0(uVar13,in_EDX);
    if (pvVar7 != (void *)0x0) {
      FUN_ffffffff808aeab0();
      piVar3 = *(int **)(in_RSI + 0x18);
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
      pcVar4 = DAT_ffffffff8400b458;
      if ((DAT_ffffffff8400b458 != (code *)0x0) && (iVar2 = *piVar3, iVar2 != 0)) {
        lVar10 = (long)piVar3 + lVar8 + lVar10;
        if (DAT_ffffffff8400b458 != (code *)&LAB_ffffffff80475a60) {
          FUN_ffffffff80658740(&DAT_ffffffff82e3cac0,DAT_ffffffff8400b458,piVar3,lVar10);
        }
        (*pcVar4)(iVar2,in_RSI,piVar3,lVar10,uVar13,0xffffffffffffffff);
      }
      FUN_ffffffff808aead0();
      return pvVar7;
    }
    pvVar7 = (void *)0x0;
  }
  else {
    lVar10 = *(long *)(in_RSI + 0x18);
    bVar1 = (&DAT_ffffffff8400b460)[__size];
    bVar6 = FUN_ffffffff8081fc70(10);
    local_38 = 0;
    lVar8 = 0x20;
    if ((short)uVar12 < 0) {
      lVar8 = (ulong)bVar6 * 8 + 0x20;
    }
    lVar10 = *(long *)((long)&DAT_ffffffff82e3c390 +
                      (ulong)*(byte *)(lVar10 + 8) * 8 + (ulong)((uint)bVar1 * 0x30) + lVar8);
    pvVar7 = (void *)uma_zalloc(lVar10,0,uVar12 & 0xffff7fff);
    if (pvVar7 != (void *)0x0) {
      local_38 = (ulong)*(uint *)(lVar10 + 0xcc);
    }
    FUN_ffffffff808aeab0();
    piVar3 = *(int **)(in_RSI + 0x18);
    if (bVar5 == 0) {
      uVar9 = *(uint *)((long)in_GS_OFFSET + 0x34);
      lVar10 = 0x1010;
    }
    else {
      uVar9 = *(uint *)((long)in_GS_OFFSET + 0x34);
      lVar10 = 0x10;
    }
    plVar11 = (long *)((long)piVar3 + (ulong)uVar9 * 0x40 + lVar10);
    if (local_38 != 0) {
      *plVar11 = *plVar11 + local_38;
      plVar11[2] = plVar11[2] + 1;
    }
    plVar11[4] = plVar11[4] | (long)(1 << (bVar1 & 0x1f));
    pcVar4 = DAT_ffffffff8400b458;
    if ((DAT_ffffffff8400b458 != (code *)0x0) && (iVar2 = *piVar3, iVar2 != 0)) {
      if (DAT_ffffffff8400b458 != (code *)&LAB_ffffffff80475a60) {
        FUN_ffffffff80658740(&DAT_ffffffff82e3cac0,DAT_ffffffff8400b458);
      }
      (*pcVar4)(iVar2,in_RSI,piVar3,plVar11,local_38,bVar1);
    }
    FUN_ffffffff808aead0();
  }
  if ((uVar12 & 2) != 0) {
    return pvVar7;
  }
  if (pvVar7 == (void *)0x0) {
    return (void *)0x0;
  }
  return pvVar7;
}

