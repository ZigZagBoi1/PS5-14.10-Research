// set_rootvnode @ ffffffff80ebbc30  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void set_rootvnode(void)

{
  code *pcVar1;
  long lVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  long *in_GS_OFFSET;
  undefined8 uStack_48;
  long lStack_40;
  undefined4 uStack_38;
  long lStack_30;
  
  iVar4 = -1;
  lStack_30 = ___stack_chk_guard;
  uVar3 = *(uint *)(*(long *)(_mountlist + 0x40) + 0x28) >> 0x17 & 2;
  if (uVar3 != 0) {
    iVar4 = func_0xffffffff8076acb0(uVar3);
  }
  pcVar1 = *(code **)(*(long *)(_mountlist + 0x38) + 0x18);
  if (0xf1 < ((ulong)((long)&UNK_ffffffff80470e18 + -(long)pcVar1) >> 3 | -(long)pcVar1 << 0x3d)) {
    func_0xffffffff80658740(0xffffffff82e43b90,pcVar1);
  }
  iVar5 = (*pcVar1)(_mountlist,0x80000,&rootvnode);
  if (iVar4 != -1) {
    func_0xffffffff8076ada0(iVar4);
  }
  if (iVar5 != 0) {
    func_0xffffffff80a01050();
    func_0xffffffff80a00f10(0xffffffff80ebbd97);
    func_0xffffffff80ec8050(0xb,&UNK_ffffffff814d2cfe);
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  uStack_48 = 0xffffffff81d1d448;
  lStack_40 = _rootvnode;
  uStack_38 = 0;
  func_0xffffffff80797ac0(*(undefined8 *)(_rootvnode + 8),&uStack_48);
  lVar2 = *(long *)(*in_GS_OFFSET + 8);
  func_0xffffffff80e78f30(*(long *)(lVar2 + 0x48) + 0x40,0,0,0);
  lVar6 = *(long *)(lVar2 + 0x48);
  if (*(long *)(lVar6 + 8) != 0) {
    func_0xffffffff80753180();
    lVar6 = *(long *)(lVar2 + 0x48);
  }
  *(long *)(lVar6 + 8) = _rootvnode;
  func_0xffffffff807530c0();
  lVar6 = *(long *)(lVar2 + 0x48);
  if (*(long *)(lVar6 + 0x10) != 0) {
    func_0xffffffff80753180();
    lVar6 = *(long *)(lVar2 + 0x48);
  }
  *(long *)(lVar6 + 0x10) = _rootvnode;
  func_0xffffffff807530c0();
  func_0xffffffff80e798b0(*(long *)(lVar2 + 0x48) + 0x40,0,0);
  if (___stack_chk_guard != lStack_30) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}

