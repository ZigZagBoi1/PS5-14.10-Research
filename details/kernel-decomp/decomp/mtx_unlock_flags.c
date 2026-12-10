// mtx_unlock_flags @ ffffffff806cfe70  (PS5 kernel 14.22, Ghidra decompilation)


void mtx_unlock_flags(ulong *param_1)

{
  ulong *puVar1;
  ulong uVar2;
  ulong uVar3;
  code *pcVar4;
  short sVar5;
  int iVar6;
  undefined8 uVar7;
  ulong *in_GS_OFFSET;
  
  pcVar4 = pcRamffffffff81cdc3e8;
  uVar3 = *in_GS_OFFSET;
  if (*(short *)(uVar3 + 0x114) != 0) {
    return;
  }
  puVar1 = param_1 + -3;
  if (*(int *)((long)param_1 + -0xc) == 0 && lRamffffffff81d0b308 != 0) {
    if (1 < ((ulong)((long)&UNK_ffffffff80470288 + -(long)pcRamffffffff81cdc3e8) >> 3 |
            -(long)pcRamffffffff81cdc3e8 << 0x3d)) {
      func_0xffffffff80658740(0xffffffff81d0a510,pcRamffffffff81cdc3e8);
    }
    (*pcVar4)(lRamffffffff81d0b308,puVar1,0,0,0,0);
  }
  if (*param_1 == uVar3) {
    LOCK();
    uVar2 = *param_1;
    if (uVar3 == uVar2) {
      *param_1 = 4;
    }
    UNLOCK();
    if (uVar3 == uVar2) goto LAB_ffffffff806cff34;
  }
  if (*(short *)(*in_GS_OFFSET + 0x114) == 0) {
    if (*(int *)((long)param_1 + -0xc) == 0) {
      func_0xffffffff806363b0(puVar1);
      uVar7 = func_0xffffffff806364d0(puVar1);
      func_0xffffffff80636b90(uVar7,0);
      *param_1 = 4;
      func_0xffffffff80636d00(uVar7,0);
      func_0xffffffff80636540(puVar1);
    }
    else {
      iVar6 = *(int *)((long)param_1 + -0xc) + -1;
      *(int *)((long)param_1 + -0xc) = iVar6;
      if (iVar6 == 0) {
        LOCK();
        *param_1 = *param_1 & 0xfffffffffffffffe;
        UNLOCK();
      }
    }
  }
LAB_ffffffff806cff34:
  sVar5 = *(short *)(uVar3 + 0x10a) + -1;
  *(short *)(uVar3 + 0x10a) = sVar5;
  if (sVar5 < 0) {
    func_0xffffffff80a01050();
    func_0xffffffff80a01710
              (0xffffffff806cff88,&UNK_ffffffff8159d38e,(long)*(short *)(uVar3 + 0x10a));
    sVar5 = *(short *)(uVar3 + 0x10a);
    uVar7 = 0xf;
  }
  else {
    if ((((*(byte *)(uVar3 + 0x108) & 4) == 0) ||
        ((int)*(short *)(uVar3 + 0x10e) + (int)*(short *)(uVar3 + 0x10c) + (int)sVar5 != 0)) ||
       (func_0xffffffff808c3030(uVar3), -1 < *(short *)(uVar3 + 0x10a))) {
      return;
    }
    func_0xffffffff80a01050();
    func_0xffffffff80a01710
              (0xffffffff806cffc0,&UNK_ffffffff8159d38e,(long)*(short *)(uVar3 + 0x10a));
    sVar5 = *(short *)(uVar3 + 0x10a);
    uVar7 = 0x13;
  }
  func_0xffffffff80ec8050(uVar7,&UNK_ffffffff8157ce17,&UNK_ffffffff8159d38e,(int)sVar5);
                    /* WARNING: Does not return */
  pcVar4 = (code *)invalidInstructionException();
  (*pcVar4)();
}

