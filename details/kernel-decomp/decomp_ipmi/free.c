// free @ ffffffff80e34e80  (PS5 kernel 14.22, Ghidra decompilation)


void free(void *__ptr)

{
  char cVar1;
  int iVar2;
  long *plVar3;
  code *pcVar4;
  uint uVar5;
  undefined8 uVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long in_RSI;
  ulong uVar10;
  long in_GS_OFFSET;
  
  if (__ptr == (void *)0x0) {
    return;
  }
  uVar6 = FUN_ffffffff80aee3b0();
  lVar7 = FUN_ffffffff8081e150(uVar6);
  cVar1 = *(char *)(lVar7 + 0x6b);
  uVar10 = (ulong)__ptr & 0xffffffffffffc000;
  uVar6 = FUN_ffffffff80aee3b0(uVar10);
  lVar7 = FUN_ffffffff80db3770(uVar6);
  plVar3 = *(long **)(lVar7 + 8);
  if (plVar3 == (long *)0x0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710(0xffffffff80e34f8a,__ptr,uVar10);
    FUN_ffffffff80ec8050(3,"free: address %p(%p) has not been allocated.\n",__ptr,uVar10);
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  if ((*(byte *)((long)plVar3 + 0x4a) & 0x20) == 0) {
    uVar10 = (ulong)*(uint *)(*plVar3 + 0x80);
    uma_zfree(*(undefined8 *)(*plVar3 + 0x50),__ptr);
  }
  else {
    uVar10 = plVar3[1];
    FUN_ffffffff80646f80();
  }
  FUN_ffffffff808aeab0();
  lVar7 = *(long *)(in_RSI + 0x18);
  if (cVar1 == '\n') {
    uVar5 = *(uint *)(in_GS_OFFSET + 0x34);
    lVar9 = 0x1010;
  }
  else {
    uVar5 = *(uint *)(in_GS_OFFSET + 0x34);
    lVar9 = 0x10;
  }
  lVar9 = lVar9 + lVar7;
  lVar8 = (ulong)uVar5 * 0x40;
  plVar3 = (long *)(lVar8 + 8 + lVar9);
  *plVar3 = *plVar3 + uVar10;
  plVar3 = (long *)(lVar8 + 0x18 + lVar9);
  *plVar3 = *plVar3 + 1;
  pcVar4 = DAT_ffffffff8400b458;
  if ((DAT_ffffffff8400b458 != (code *)0x0) && (iVar2 = *(int *)(lVar7 + 4), iVar2 != 0)) {
    if (DAT_ffffffff8400b458 != (code *)&LAB_ffffffff80475a60) {
      FUN_ffffffff80658740(&DAT_ffffffff82e3c8d0,DAT_ffffffff8400b458,lVar7,lVar9 + lVar8);
    }
    (*pcVar4)(iVar2);
  }
  FUN_ffffffff808aead0();
  return;
}

