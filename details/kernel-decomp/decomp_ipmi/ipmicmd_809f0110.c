// ipmicmd_809f0110 @ ffffffff809f0110  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809f0110(ulong param_1,ulong *param_2,undefined4 *param_3)

{
  uint uVar1;
  uint uVar2;
  long lVar3;
  code *pcVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  ulong uVar8;
  uint uVar9;
  ulong uVar10;
  long *in_GS_OFFSET;
  undefined8 local_80;
  undefined8 local_70;
  long local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_68 = 0;
  local_70 = 0;
  local_58 = 0;
  iVar6 = ipmi_acquire_kid(param_1,0x8002,&local_60,0x3ffffff);
  if (iVar6 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    iVar6 = 0;
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar3 = *(long *)(local_60 + 0x28);
    uVar1 = *(uint *)(lVar3 + 0x20);
    uVar10 = (ulong)uVar1;
    if ((uVar1 & 0x20000) == 0) {
      iVar6 = 3;
      uVar9 = 0x4650001;
      uVar2 = 0xffffffff;
    }
    else {
      uVar2 = *(uint *)(lVar3 + 0x38);
      uVar9 = 0x4650000;
      uVar10 = 0;
    }
    FUN_ffffffff80e798b0(lVar3,0,0);
    FUN_ffffffff80817330(param_1,0x8002,0);
    bVar5 = true;
    if ((uVar1 & 0x20000) == 0) {
      local_80 = 0;
    }
    else {
      iVar6 = ipmi_acquire_kid(uVar2,0x8001,&local_68,0x3ffffff);
      if (iVar6 != 0) {
        uVar8 = (ulong)uVar2;
        local_80 = 0;
        uVar10 = 0;
        uVar9 = uVar9 | 2;
        goto LAB_ffffffff809f0281;
      }
      iVar6 = 0;
      FUN_ffffffff80e78f30(local_68 + 0x28,0,0,0);
      local_70 = *(undefined8 *)(local_68 + 0x48);
      FUN_ffffffff80e798b0(local_68 + 0x28,0,0);
      FUN_ffffffff80817330(uVar2,0x8001,0);
      uVar10 = *param_2;
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      iVar7 = copyout(&local_70,uVar10,8);
      if (iVar7 == 0) {
        *param_3 = 0;
        goto LAB_ffffffff809f03c6;
      }
      uVar10 = *param_2;
      uVar9 = 0x4650003;
      bVar5 = false;
      local_80 = 0xa0020320;
      iVar6 = iVar7;
    }
    uVar8 = (ulong)uVar2;
  }
  else {
    uVar9 = 0x4650000;
    uVar8 = 0xffffffff;
    bVar5 = false;
    uVar10 = 0;
    local_80 = 0xa0020320;
  }
LAB_ffffffff809f0281:
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x4717,uVar8,0xffffffff,param_1,iVar6 + -0x7ffe0000,uVar9,uVar10,
             &local_58);
  iVar7 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e3e0,DAT_ffffffff83e369a0);
    }
    (*pcVar4)(8,2,0x4717,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              uVar8 | (param_1 & 0xffff) << 0x20 | 0xffff0000,CONCAT44(uVar9,iVar6 + -0x7ffe0000),
              uVar10);
  }
  if ((!bVar5) && (lVar3 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar3 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar3 + 0x9c),lVar3 + 0x294,local_80,uVar9,uVar10);
    FUN_ffffffff80eccfe0(lVar3,local_80);
  }
LAB_ffffffff809f03c6:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar6;
}

