// free @ ffffffff80e34e80  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Possible PIC construction at 0xffffffff80c1cf8f: Changing call to branch */
/* WARNING: Removing unreachable block (ram,0xffffffff80c1cf94) */
/* WARNING: Removing unreachable block (ram,0xffffffff80c1cfa3) */
/* WARNING: Removing unreachable block (ram,0xffffffff80c1cfa5) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void free(ulong param_1,long param_2)

{
  char cVar1;
  int iVar2;
  long *plVar3;
  code *pcVar4;
  uint uVar5;
  undefined8 uVar6;
  long lVar7;
  ulong uVar8;
  long lVar9;
  long unaff_RBX;
  undefined8 *puVar10;
  undefined1 *unaff_RBP;
  undefined8 unaff_R12;
  undefined8 unaff_R14;
  ulong uVar11;
  undefined8 unaff_R15;
  long *in_GS_OFFSET;
  
  if (param_1 == 0) {
    return;
  }
  uVar6 = func_0xffffffff80aee3b0();
  lVar7 = func_0xffffffff8081e150(uVar6);
  cVar1 = *(char *)(lVar7 + 0x6b);
  uVar11 = param_1 & 0xffffffffffffc000;
  uVar6 = func_0xffffffff80aee3b0(uVar11);
  lVar7 = func_0xffffffff80db3770(uVar6);
  plVar3 = *(long **)(lVar7 + 8);
  if (plVar3 == (long *)0x0) {
    func_0xffffffff80a01050();
    func_0xffffffff80a01710(0xffffffff80e34f8a,param_1,uVar11);
    func_0xffffffff80ec8050(3,&UNK_ffffffff81564ed1,param_1,uVar11);
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  if ((*(byte *)((long)plVar3 + 0x4a) & 0x20) == 0) {
    uVar11 = (ulong)*(uint *)(*plVar3 + 0x80);
    func_0xffffffff80644f20(*(undefined8 *)(*plVar3 + 0x50),param_1,param_2);
  }
  else {
    uVar11 = plVar3[1];
    func_0xffffffff80646f80();
  }
  func_0xffffffff808aeab0();
  lVar7 = *(long *)(param_2 + 0x18);
  if (cVar1 == '\n') {
    uVar5 = *(uint *)((long)in_GS_OFFSET + 0x34);
    lVar9 = 0x1010;
  }
  else {
    uVar5 = *(uint *)((long)in_GS_OFFSET + 0x34);
    lVar9 = 0x10;
  }
  lVar9 = lVar9 + lVar7;
  uVar8 = (ulong)uVar5 * 0x40;
  plVar3 = (long *)(uVar8 + 8 + lVar9);
  *plVar3 = *plVar3 + uVar11;
  plVar3 = (long *)(uVar8 + 0x18 + lVar9);
  *plVar3 = *plVar3 + 1;
  pcVar4 = _DAT_ffffffff8400b458;
  if ((_DAT_ffffffff8400b458 != (code *)0x0) && (iVar2 = *(int *)(lVar7 + 4), iVar2 != 0)) {
    if (_DAT_ffffffff8400b458 != (code *)&UNK_ffffffff80475a60) {
      func_0xffffffff80658740(0xffffffff82e3c8d0,_DAT_ffffffff8400b458,lVar7,lVar9 + uVar8);
    }
    uVar8 = (*pcVar4)(iVar2,param_2,lVar7,lVar9 + uVar8,uVar11,0);
  }
  while( true ) {
    *(undefined1 **)((long)register0x00000020 + -8) = unaff_RBP;
    *(long *)((long)register0x00000020 + -0x10) = unaff_RBX;
    *(ulong *)((long)register0x00000020 + -0x18) = uVar8;
    plVar3 = (long *)*in_GS_OFFSET;
    if (*(int *)((long)plVar3 + 0x47c) != 1) {
      *(int *)((long)plVar3 + 0x47c) = *(int *)((long)plVar3 + 0x47c) + -1;
      return;
    }
    *(undefined4 *)((long)plVar3 + 0x47c) = 0;
    if ((*(byte *)(plVar3 + 0x21) & 1) == 0) {
      return;
    }
    if (_DAT_ffffffff837c81ac != 0) {
      return;
    }
    *(undefined4 *)((long)plVar3 + 0x47c) = 1;
    *(undefined8 *)((long)register0x00000020 + -0x20) = 0xffffffff808aeb26;
    func_0xffffffff806d0770(plVar3,0,&UNK_ffffffff81515e9d,0xd3);
    *(int *)((long)plVar3 + 0x47c) = *(int *)((long)plVar3 + 0x47c) + -1;
    uVar6 = 0x608;
    if ((*(uint *)((long)plVar3 + 0xe4) & 0x20) == 0) {
      uVar6 = 0x602;
    }
    *(undefined8 *)((long)register0x00000020 + -0x20) = 0xffffffff808aeb48;
    func_0xffffffff80e32a30(uVar6,0);
    pcVar4 = pcRamffffffff81cdc3e8;
    lVar7 = *plVar3;
    uVar6 = *(undefined8 *)((long)register0x00000020 + -0x10);
    *(undefined8 *)((long)register0x00000020 + -8) = *(undefined8 *)((long)register0x00000020 + -8);
    *(undefined8 *)((long)register0x00000020 + -0x10) = unaff_R15;
    *(undefined8 *)((long)register0x00000020 + -0x18) = unaff_R14;
    *(undefined8 *)((long)register0x00000020 + -0x20) = unaff_R12;
    *(undefined8 *)((long)register0x00000020 + -0x28) = uVar6;
    if (*(short *)(*in_GS_OFFSET + 0x114) != 0) break;
    if ((*(byte *)(lVar7 + 8) & 0x40) != 0) {
      *(undefined8 *)((long)register0x00000020 + -0x30) = 0xffffffff806d0490;
      func_0xffffffff806d04b0(lVar7,lVar7,0,0);
                    /* WARNING: Does not return */
      pcVar4 = (code *)invalidInstructionException();
      (*pcVar4)();
    }
    if (*(int *)(lVar7 + 0xc) == 0) {
      uVar8 = 0;
      if (lRamffffffff81d0b488 != 0) {
        if (1 < ((ulong)((long)&UNK_ffffffff80470288 + -(long)pcRamffffffff81cdc3e8) >> 3 |
                -(long)pcRamffffffff81cdc3e8 << 0x3d)) {
          *(undefined8 *)((long)register0x00000020 + -0x30) = 0xffffffff806d04a4;
          func_0xffffffff80658740(0xffffffff81d0a570,pcRamffffffff81cdc3e8);
        }
        *(undefined8 *)((long)register0x00000020 + -0x30) = 0xffffffff806d0483;
        uVar8 = (*pcVar4)(lRamffffffff81d0b488,lVar7,0,0,0,0);
      }
      *(undefined8 *)(lVar7 + 0x18) = 4;
    }
    else {
      uVar5 = *(int *)(lVar7 + 0xc) - 1;
      uVar8 = (ulong)uVar5;
      *(uint *)(lVar7 + 0xc) = uVar5;
    }
    unaff_R12 = *(undefined8 *)((long)register0x00000020 + -0x20);
    unaff_R14 = *(undefined8 *)((long)register0x00000020 + -0x18);
    unaff_R15 = *(undefined8 *)((long)register0x00000020 + -0x10);
    unaff_RBP = (undefined1 *)((long)register0x00000020 + -8);
    *(undefined8 *)((long)register0x00000020 + -8) = *(undefined8 *)((long)register0x00000020 + -8);
    *(undefined8 *)((long)register0x00000020 + -0x10) =
         *(undefined8 *)((long)register0x00000020 + -0x28);
    *(ulong *)((long)register0x00000020 + -0x18) = uVar8;
    unaff_RBX = *in_GS_OFFSET;
    puVar10 = (undefined8 *)((long)register0x00000020 + -0x20);
    register0x00000020 = (BADSPACEBASE *)((long)register0x00000020 + -0x20);
    *puVar10 = 0xffffffff80c1cf94;
  }
  return;
}

