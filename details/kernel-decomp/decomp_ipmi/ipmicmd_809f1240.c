// ipmicmd_809f1240 @ ffffffff809f1240  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809f1240(ulong param_1,undefined8 *param_2,undefined4 *param_3)

{
  long lVar1;
  code *pcVar2;
  bool bVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  undefined8 uVar7;
  long *in_GS_OFFSET;
  long local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_40 = 0;
  local_48 = 0;
  local_50 = 0;
  local_58 = 0;
  iVar4 = ipmi_acquire_kid(param_1,0x8004,&local_60,0x3ffffff);
  if (iVar4 == 0) {
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    if ((*(byte *)(*(long *)(local_60 + 0x28) + 0x23) & 0x20) == 0) {
      FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
      iVar5 = 0;
      FUN_ffffffff80e798b0(*(undefined8 *)(local_60 + 0x28),0,0);
      FUN_ffffffff80817330(param_1 & 0xffffffff,0x8004,0);
      uVar7 = *param_2;
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      iVar4 = copyout(&local_58,uVar7,0x19);
      if (iVar4 == 0) {
        *param_3 = 0;
        goto LAB_ffffffff809f14ac;
      }
      lVar6 = 0x46b0001;
      uVar7 = 0xa0020320;
      bVar3 = false;
    }
    else {
      bVar3 = true;
      uVar7 = 0;
      FUN_ffffffff80e798b0(*(long *)(local_60 + 0x28),0,0);
      iVar4 = 2;
      lVar6 = 0x46b0001;
    }
  }
  else {
    bVar3 = true;
    lVar6 = 0x46b0000;
    uVar7 = 0;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x271c,0xffffffff,param_1 & 0xffffffff,0xffffffff,iVar4 + 0x80020000U,
             lVar6,0,&local_58);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e4a0,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x271c,local_58,local_50,local_48,local_40,
              (ulong)(uint)((int)param_1 << 0x10) | 0xffff0000ffff,
              (ulong)(iVar4 + 0x80020000U) | lVar6 << 0x20,0);
  }
  iVar5 = iVar4;
  if ((!bVar3) && (lVar1 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar1 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar1 + 0x9c),lVar1 + 0x294,uVar7,lVar6,0);
    FUN_ffffffff80eccfe0(lVar1,uVar7);
  }
LAB_ffffffff809f14ac:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar5;
}

