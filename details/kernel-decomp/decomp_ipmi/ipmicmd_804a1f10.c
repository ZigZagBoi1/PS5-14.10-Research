// ipmicmd_804a1f10 @ ffffffff804a1f10  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_804a1f10(long param_1,int param_2,undefined4 *param_3,undefined4 *param_4)

{
  int iVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  code *pcVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  char *pcVar9;
  long lVar10;
  undefined8 uVar11;
  uint uVar12;
  long *in_GS_OFFSET;
  long local_a8;
  ulong local_98;
  undefined2 local_90;
  long local_88;
  undefined8 local_7c;
  undefined4 local_74;
  undefined8 local_70;
  undefined8 local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_58 = 0;
  iVar6 = ipmi_acquire_kid(param_2,0x8004,&local_60,0x7ffffff);
  if (iVar6 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar10 = *(long *)(local_60 + 0x28);
    if (*(long *)(lVar10 + 0x460) == 0) {
      uVar8 = 0xffffffff;
    }
    else {
      uVar8 = *(uint *)(*(long *)(lVar10 + 0x460) + 8);
    }
    local_98 = (ulong)*(uint *)(lVar10 + 0x38);
    iVar7 = *(int *)(lVar10 + 0x3c);
    iVar1 = *(int *)(*(long *)(param_1 + 8) + 0xbc);
    if ((iVar7 == iVar1) && ((*(byte *)(lVar10 + 0x23) & 8) != 0)) {
      if (*(int *)(lVar10 + 0x4c) != *(int *)(param_1 + 0x9c)) {
        iVar6 = 0x16;
        local_a8 = 0xa002031f;
        uVar11 = CONCAT44(*(int *)(lVar10 + 0x4c),iVar7);
        local_88 = 0x2220002;
        goto LAB_ffffffff804a2045;
      }
      uVar11 = 0;
      bVar5 = true;
      local_a8 = 0;
      iVar6 = 0;
      local_88 = 0x2220000;
    }
    else {
      iVar6 = 2;
      local_a8 = 0;
      uVar11 = CONCAT44(iVar7,iVar1);
      local_88 = 0x2220001;
LAB_ffffffff804a2045:
      bVar5 = false;
    }
    uVar2 = *(undefined4 *)(lVar10 + 0x1a8);
    uVar3 = *(undefined4 *)(local_60 + 0x10);
    FUN_ffffffff80e798b0(lVar10,0,0);
    FUN_ffffffff80817330(param_2,0x8004,0);
    FUN_ffffffff80e2b5f0(param_1,0x1706,local_98,param_2,uVar8,*param_3,0,0,&local_58);
    iVar7 = FUN_ffffffff80d2f940();
    pcVar4 = DAT_ffffffff83e369a0;
    if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff81cd2d80,DAT_ffffffff83e369a0);
      }
      (*pcVar4)(8,2,0x1706,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                local_98 & 0xffff | (ulong)(uint)(param_2 << 0x10) | (ulong)(uVar8 & 0xffff) << 0x20
                ,*param_3,0);
    }
    if (!bVar5) goto joined_r0xffffffff804a21aa;
    iVar6 = FUN_ffffffff805a85d0(uVar2,0xc,0,&local_68,&local_70,local_98,uVar3);
    if (iVar6 != 0) {
      if (iVar6 == 0xc) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a01710(0xffffffff804a2474,(long)param_2,0xc);
        pcVar9 = "syscallSendDisconnectRes(0x%08x) -> beginSendChannel()=%d";
        uVar11 = 0x34;
        iVar6 = 0xc;
        goto LAB_ffffffff804a24cd;
      }
      uVar11 = 0xc;
      local_a8 = 0;
      local_88 = 0x2220003;
      goto joined_r0xffffffff804a21aa;
    }
    local_7c = 0xc00000004;
    local_74 = *param_3;
    FUN_ffffffff805a7d20(local_68,0,&local_7c,0xc);
    iVar6 = FUN_ffffffff805a9470(local_70);
    if (iVar6 != 0) {
      FUN_ffffffff80a01050();
      FUN_ffffffff80a01710(0xffffffff804a24a2,(long)param_2,(long)iVar6);
      pcVar9 = "syscallSendDisconnectRes(0x%08x) -> endSendChannel()=%d";
      uVar11 = 0x38;
LAB_ffffffff804a24cd:
      FUN_ffffffff80ec8050(uVar11,pcVar9,param_2,iVar6);
                    /* WARNING: Does not return */
      pcVar4 = (code *)invalidInstructionException();
      (*pcVar4)();
    }
LAB_ffffffff804a2245:
    iVar6 = 0;
    *param_4 = 0;
  }
  else {
    uVar11 = 0;
    local_a8 = 0;
    local_98 = 0xffffffff;
    local_88 = 0x2220000;
    uVar8 = 0xffffffff;
joined_r0xffffffff804a21aa:
    if (iVar6 == 4) {
      uVar12 = 0x80020004;
      goto LAB_ffffffff804a22d4;
    }
    if (iVar6 == 0) goto LAB_ffffffff804a2245;
  }
  iVar7 = ipmi_acquire_kid(param_2,0x8004,&local_60,0x7ffffff);
  if (iVar7 == 0) {
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar10 = *(long *)(local_60 + 0x28);
    if (*(int *)(lVar10 + 0x4c) == *(int *)(param_1 + 0x9c)) {
      FUN_ffffffff8074b500();
      lVar10 = *(long *)(local_60 + 0x28);
    }
    FUN_ffffffff80e798b0(lVar10,0,0);
    FUN_ffffffff80817330(param_2,0x8004,0);
  }
  uVar12 = iVar6 + 0x80020000;
  if (iVar6 == 0) {
    uVar12 = 0;
  }
LAB_ffffffff804a22d4:
  FUN_ffffffff80e2b5f0(param_1,0x1707,local_98,param_2,uVar8,uVar12,local_88,uVar11,&local_58);
  iVar7 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd2da0,DAT_ffffffff83e369a0);
    }
    local_90 = (undefined2)uVar8;
    (*pcVar4)(8,2,0x1707,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)CONCAT24(local_90,(uint)(ushort)local_98 | param_2 << 0x10),
              (ulong)uVar12 | local_88 << 0x20,uVar11);
  }
  if ((local_a8 != 0) &&
     (lVar10 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar10 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar10 + 0x9c),lVar10 + 0x294,local_a8,local_88,uVar11);
    FUN_ffffffff80eccfe0(lVar10,local_a8);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar6;
}

