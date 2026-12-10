// conn_f4a0 @ ffffffff8059f4a0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 conn_f4a0(long param_1,long param_2,ulong param_3,byte *param_4)

{
  uint *puVar1;
  long lVar2;
  long *plVar3;
  code *pcVar4;
  int iVar5;
  undefined8 uVar6;
  ulong uVar7;
  long *in_GS_OFFSET;
  
  lVar2 = *in_GS_OFFSET;
  if (*(int *)(*(long *)(lVar2 + 8) + 0xbc) != *(int *)(param_1 + 0x10)) {
    iVar5 = FUN_ffffffff808119c0(*(undefined8 *)(lVar2 + 0x140));
    if ((iVar5 != 0) && ((*(byte *)(param_1 + 0x7e) & 4) == 0)) {
      iVar5 = *(int *)(*(long *)(lVar2 + 8) + 0xbc);
      param_4[0x10] = 0x20;
      param_4[0x11] = 3;
      param_4[0x12] = 2;
      param_4[0x13] = 0xa0;
      param_4[0x14] = 0;
      param_4[0x15] = 0;
      param_4[0x16] = 0;
      param_4[0x17] = 0;
      *param_4 = *param_4 | 0x28;
      *(long *)(param_4 + 8) = (long)iVar5;
      return 0xd;
    }
    iVar5 = FUN_ffffffff80811680(*(undefined8 *)(lVar2 + 0x140));
    if ((iVar5 == 0) && ((*(byte *)(param_1 + 0x7e) & 2) == 0)) {
      iVar5 = *(int *)(*(long *)(lVar2 + 8) + 0xbc);
      param_4[0x10] = 0x20;
      param_4[0x11] = 3;
      param_4[0x12] = 2;
      param_4[0x13] = 0xa0;
      param_4[0x14] = 0;
      param_4[0x15] = 0;
      param_4[0x16] = 0;
      param_4[0x17] = 0;
      *param_4 = *param_4 | 0x29;
      *(long *)(param_4 + 8) = (long)iVar5;
      return 1;
    }
  }
  if (*(ulong *)(param_1 + 0x80) < param_3) {
    param_4[0x10] = 0x1f;
    param_4[0x11] = 3;
    param_4[0x12] = 2;
    param_4[0x13] = 0xa0;
    param_4[0x14] = 0;
    param_4[0x15] = 0;
    param_4[0x16] = 0;
    param_4[0x17] = 0;
    *param_4 = *param_4 | 0x2a;
    *(ulong *)(param_4 + 8) = param_3;
    uVar6 = 0xc;
  }
  else if (((*(byte *)(param_1 + 0x7e) & 1) == 0) &&
          (uVar7 = (ulong)*(uint *)(*(long *)(param_2 + 0x28) + 0x58), 1 < uVar7)) {
    param_4[0x10] = 0x1f;
    param_4[0x11] = 3;
    param_4[0x12] = 2;
    param_4[0x13] = 0xa0;
    param_4[0x14] = 0;
    param_4[0x15] = 0;
    param_4[0x16] = 0;
    param_4[0x17] = 0;
    *param_4 = *param_4 | 0x2b;
    *(ulong *)(param_4 + 8) = uVar7;
    uVar6 = 0x16;
  }
  else if (*(int *)(param_1 + 0x70) == 0x40) {
    param_4[0x10] = 0x20;
    param_4[0x11] = 3;
    param_4[0x12] = 2;
    param_4[0x13] = 0xa0;
    param_4[0x14] = 0;
    param_4[0x15] = 0;
    param_4[0x16] = 0;
    param_4[0x17] = 0;
    *param_4 = *param_4 | 0x2c;
    param_4[8] = 0;
    param_4[9] = 0;
    param_4[10] = 0;
    param_4[0xb] = 0;
    param_4[0xc] = 0;
    param_4[0xd] = 0;
    param_4[0xe] = 0;
    param_4[0xf] = 0;
    uVar6 = 0x23;
  }
  else {
    if ((*(byte *)(*(long *)(param_2 + 0x28) + 0x20) & 4) != 0) {
      FUN_ffffffff80a01050();
      FUN_ffffffff80a00fa0(0xffffffff8059f637,*(undefined4 *)(*(long *)(param_2 + 0x28) + 0x20));
      FUN_ffffffff80ec8050
                (8,"checkServerConfig(), flags(0x%08x) & CONNECTION_CB_FLAG_LINKED_SERVER_CB",
                 *(undefined4 *)(*(long *)(param_2 + 0x28) + 0x20));
                    /* WARNING: Does not return */
      pcVar4 = (code *)invalidInstructionException();
      (*pcVar4)();
    }
    *(undefined4 *)(*(long *)(param_2 + 0x28) + 0x38) = *(undefined4 *)(param_1 + 8);
    *(undefined4 *)(*(long *)(param_2 + 0x28) + 0x3c) = *(undefined4 *)(param_1 + 0x10);
    *(undefined8 *)(*(long *)(param_2 + 0x28) + 0x40) = *(undefined8 *)(param_1 + 0x88);
    puVar1 = (uint *)(*(long *)(param_2 + 0x28) + 0x20);
    *puVar1 = *puVar1 | 4;
    *(undefined8 *)(*(long *)(param_2 + 0x28) + 0x28) = 0;
    plVar3 = *(long **)(param_1 + 0x68);
    *(long **)(*(long *)(param_2 + 0x28) + 0x30) = plVar3;
    lVar2 = *(long *)(param_2 + 0x28);
    *plVar3 = lVar2;
    uVar6 = 0;
    *(long *)(param_1 + 0x68) = lVar2 + 0x28;
    *(int *)(param_1 + 0x70) = *(int *)(param_1 + 0x70) + 1;
  }
  return uVar6;
}

