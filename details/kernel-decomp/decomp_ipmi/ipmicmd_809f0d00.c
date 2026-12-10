// ipmicmd_809f0d00 @ ffffffff809f0d00  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809f0d00(ulong param_1,ulong *param_2,undefined4 *param_3)

{
  uint uVar1;
  long lVar2;
  code *pcVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  ulong uVar8;
  long *in_GS_OFFSET;
  undefined8 local_80;
  undefined4 local_64;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_64 = 0xffffffff;
  local_58 = 0;
  iVar5 = ipmi_acquire_kid(param_1,0x8004,&local_60,0x3ffffff);
  bVar4 = true;
  if (iVar5 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    iVar5 = 0;
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar2 = *(long *)(local_60 + 0x28);
    uVar1 = *(uint *)(lVar2 + 0x20);
    uVar8 = (ulong)uVar1;
    if ((uVar1 & 0x4000000) == 0) {
      uVar7 = 0x4690001;
      iVar5 = 3;
    }
    else {
      local_64 = *(undefined4 *)(lVar2 + 0x3c);
      uVar8 = 0;
      uVar7 = 0x4690000;
    }
    local_80 = 0;
    FUN_ffffffff80e798b0(lVar2,0,0);
    FUN_ffffffff80817330(param_1 & 0xffffffff,0x8004,0);
    if ((uVar1 & 0x4000000) != 0) {
      uVar8 = *param_2;
      iVar6 = 0;
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      iVar5 = copyout(&local_64,uVar8,4);
      if (iVar5 == 0) {
        *param_3 = 0;
        goto LAB_ffffffff809f0fa3;
      }
      uVar8 = *param_2;
      bVar4 = false;
      local_80 = 0xa0020320;
      uVar7 = uVar7 | 2;
    }
  }
  else {
    uVar7 = 0x4690000;
    local_80 = 0;
    uVar8 = 0;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x271a,0xffffffff,param_1 & 0xffffffff,0xffffffff,iVar5 + -0x7ffe0000,
             uVar7,uVar8,&local_58);
  iVar6 = FUN_ffffffff80d2f940();
  pcVar3 = DAT_ffffffff83e369a0;
  if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e460,DAT_ffffffff83e369a0);
    }
    (*pcVar3)(8,2,0x271a,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)(uint)((int)param_1 << 0x10) | 0xffff0000ffff,
              CONCAT44(uVar7,iVar5 + -0x7ffe0000),uVar8);
  }
  iVar6 = iVar5;
  if ((!bVar4) && (lVar2 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar2 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar2 + 0x9c),lVar2 + 0x294,local_80,uVar7,uVar8);
    FUN_ffffffff80eccfe0(lVar2,local_80);
  }
LAB_ffffffff809f0fa3:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return iVar6;
}

