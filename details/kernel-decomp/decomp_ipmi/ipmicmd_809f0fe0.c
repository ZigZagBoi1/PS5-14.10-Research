// ipmicmd_809f0fe0 @ ffffffff809f0fe0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809f0fe0(ulong param_1,undefined8 *param_2,undefined4 *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  long lVar3;
  code *pcVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  long lVar8;
  ulong uVar9;
  long *in_GS_OFFSET;
  undefined8 local_70;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  uVar9 = param_1 & 0xffffffff;
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_58 = 0;
  iVar5 = ipmi_acquire_kid(param_1,0x8001,&local_60,0x3ffffff);
  if (iVar5 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    uVar1 = *param_2;
    iVar7 = 0;
    uVar2 = *(undefined8 *)(local_60 + 0x18);
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar6 = copyout(uVar2,uVar1,0x19);
    FUN_ffffffff80817330(uVar9,0x8001,0);
    if (iVar6 == 0) {
      *param_3 = 0;
      goto LAB_ffffffff809f1204;
    }
    lVar8 = 0x46a0001;
    local_70 = 0xa0020320;
  }
  else {
    lVar8 = 0x46a0000;
    local_70 = 0;
    iVar6 = iVar5;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x1719,uVar9,0xffffffff,0xffffffff,iVar6 + 0x80020000U,lVar8,0,&local_58)
  ;
  iVar7 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e480,DAT_ffffffff83e369a0);
    }
    (*pcVar4)(8,2,0x1719,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              uVar9 | 0xffffffff0000,(ulong)(iVar6 + 0x80020000U) | lVar8 << 0x20,0);
  }
  iVar7 = iVar6;
  if ((iVar5 == 0) && (lVar3 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar3 + 8) + 0x5d4)))
  {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar3 + 0x9c),lVar3 + 0x294,local_70,lVar8,0);
    FUN_ffffffff80eccfe0(lVar3,local_70);
  }
LAB_ffffffff809f1204:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar7;
}

