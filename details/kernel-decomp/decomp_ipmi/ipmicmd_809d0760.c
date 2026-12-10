// ipmicmd_809d0760 @ ffffffff809d0760  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809d0760(undefined8 param_1,uint param_2,uint *param_3,undefined4 *param_4)

{
  int *piVar1;
  code *pcVar2;
  bool bVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  long lVar8;
  undefined4 uVar9;
  int iVar10;
  long *in_GS_OFFSET;
  long local_80;
  long local_70;
  ushort local_64;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_58 = 0;
  iVar4 = ipmi_acquire_kid(param_2,0x8002,&local_60,0x3ffffff);
  if (iVar4 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    LOCK();
    *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
    UNLOCK();
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar8 = *(long *)(local_60 + 0x28);
    if (*(long *)(lVar8 + 0x198) == 0) {
      iVar6 = -1;
    }
    else {
      iVar6 = *(int *)(*(long *)(lVar8 + 0x198) + 8);
    }
    uVar9 = *(undefined4 *)(lVar8 + 0x38);
    uVar7 = *(uint *)(lVar8 + 0x20);
    local_80 = 0xa0020320;
    if ((uVar7 & 0x20000) == 0) {
      iVar4 = 3;
      local_70 = 0x4930001;
LAB_ffffffff809d0898:
      bVar3 = false;
    }
    else {
      uVar7 = *param_3;
      iVar4 = 0;
      if (*(uint *)(lVar8 + 400) <= uVar7) {
        iVar4 = 0x16;
        local_70 = 0x4930002;
        goto LAB_ffffffff809d0898;
      }
      FUN_ffffffff809d04a0(lVar8,uVar7,*(undefined8 *)(param_3 + 2),param_2,&local_58);
      bVar3 = true;
      uVar7 = 0;
      local_80 = 0;
      lVar8 = *(long *)(local_60 + 0x28);
      local_70 = 0x4930000;
    }
    FUN_ffffffff80e798b0(lVar8,0,0);
    LOCK();
    piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar10 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar10 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    iVar10 = 0;
    FUN_ffffffff80817330(param_2,0x8002,0);
    if (bVar3) {
      *param_4 = 0;
      goto LAB_ffffffff809d09c9;
    }
  }
  else {
    local_70 = 0x4930000;
    uVar9 = 0xffffffff;
    uVar7 = 0;
    iVar6 = -1;
    local_80 = 0xa0020320;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x4713,uVar9,iVar6,param_2,iVar4 + 0x80020000U,local_70,uVar7,&local_58);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  iVar10 = iVar4;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff827648c0,DAT_ffffffff83e369a0);
    }
    local_64 = (ushort)uVar9;
    (*pcVar2)(8,2,0x4713,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)local_64 | (ulong)(param_2 & 0xffff) << 0x20 | (ulong)(uint)(iVar6 << 0x10),
              (ulong)(iVar4 + 0x80020000U) | local_70 << 0x20,uVar7);
  }
LAB_ffffffff809d09c9:
  if ((local_80 != 0) &&
     (lVar8 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar8 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar8 + 0x9c),lVar8 + 0x294,local_80,local_70,uVar7);
    FUN_ffffffff80eccfe0(lVar8,local_80);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar10;
}

