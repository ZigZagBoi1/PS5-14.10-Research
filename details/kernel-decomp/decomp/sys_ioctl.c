// sys_ioctl @ ffffffff806f5f70  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong sys_ioctl(long param_1,undefined4 *param_2)

{
  undefined8 uVar1;
  code *pcVar2;
  ulong uVar3;
  undefined4 *puVar4;
  uint uVar5;
  ulong uVar6;
  undefined8 *in_GS_OFFSET;
  undefined4 auStack_b8 [32];
  long lStack_38;
  
  lStack_38 = ___stack_chk_guard;
  uVar6 = *(ulong *)(param_2 + 2);
  if (uVar6 >> 0x20 != 0) {
    printf(&UNK_ffffffff81512f17,*(undefined4 *)(*(long *)(param_1 + 8) + 0xbc),param_1 + 0x294,
           uVar6);
    uVar6 = (ulong)(uint)param_2[2];
    *(ulong *)(param_2 + 2) = uVar6;
  }
  uVar3 = 0x19;
  if ((uVar6 & 0xe0000000) == 0) goto LAB_ffffffff806f6146;
  uVar5 = (uint)uVar6 >> 0x10 & 0x1fff;
  if ((uVar6 & 0xc0000000) != 0 && uVar5 == 0) goto LAB_ffffffff806f6146;
  if ((uVar6 & 0x20000000) == 0) {
    if (uVar5 == 0) {
LAB_ffffffff806f6052:
      puVar4 = param_2 + 4;
      goto LAB_ffffffff806f6056;
    }
    if (uVar5 < 0x81) {
      puVar4 = auStack_b8;
    }
    else {
      puVar4 = (undefined4 *)malloc(uVar5,0xffffffff81d0cfb0,2);
    }
  }
  else {
    if (uVar5 == 0) goto LAB_ffffffff806f6052;
    if (uVar5 != 4) goto LAB_ffffffff806f6146;
    auStack_b8[0] = param_2[4];
    puVar4 = auStack_b8;
LAB_ffffffff806f6056:
    uVar5 = 0;
  }
  if ((int)(uint)uVar6 < 0) {
    uVar1 = *(undefined8 *)(param_2 + 4);
    func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff815cf09b,0);
    uVar3 = copyin(uVar1,puVar4,uVar5);
    if ((int)uVar3 == 0) goto LAB_ffffffff806f60db;
  }
  else {
    if ((uVar6 & 0x40000000) != 0) {
      bzero(puVar4,uVar5);
    }
LAB_ffffffff806f60db:
    uVar3 = func_0xffffffff806f6170(param_1,*param_2,uVar6,puVar4);
    if (((int)uVar3 == 0) && (uVar3 = 0, (uVar6 & 0x40000000) != 0)) {
      uVar1 = *(undefined8 *)(param_2 + 4);
      func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff8158597b,0);
      uVar3 = func_0xffffffff80460e00(puVar4,uVar1,uVar5);
    }
  }
  if (0x80 < uVar5) {
    uVar3 = uVar3 & 0xffffffff;
    free(puVar4,0xffffffff81d0cfb0);
  }
LAB_ffffffff806f6146:
  if (___stack_chk_guard != lStack_38) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar3;
}

