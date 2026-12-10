// ipmicmd_809f04b0 @ ffffffff809f04b0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809f04b0(ulong param_1,undefined8 *param_2,undefined4 *param_3)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  long lVar7;
  ulong uVar8;
  long *in_GS_OFFSET;
  undefined8 local_70;
  undefined8 local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  uVar8 = param_1 & 0xffffffff;
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_58 = 0;
  iVar3 = ipmi_acquire_kid(param_1,0x8001,&local_60,0x3ffffff);
  if (iVar3 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    FUN_ffffffff80e78f30(local_60 + 0x28,0,0,0);
    local_68 = *(undefined8 *)(local_60 + 0x90);
    FUN_ffffffff80e798b0(local_60 + 0x28,0,0);
    FUN_ffffffff80817330(uVar8,0x8001,0);
    uVar6 = *param_2;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar4 = copyout(&local_68,uVar6,8);
    if (iVar4 == 0) {
      *param_3 = 0;
      iVar4 = 0;
      goto LAB_ffffffff809f06ec;
    }
    uVar6 = *param_2;
    lVar7 = 0x4660001;
    local_70 = 0xa0020320;
  }
  else {
    lVar7 = 0x4660000;
    uVar6 = 0;
    local_70 = 0;
    iVar4 = iVar3;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x1718,uVar8,0xffffffff,0xffffffff,iVar4 + 0x80020000U,lVar7,uVar6,
             &local_58);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e400,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x1718,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              uVar8 | 0xffffffff0000,(ulong)(iVar4 + 0x80020000U) | lVar7 << 0x20,uVar6);
  }
  if ((iVar3 == 0) && (lVar1 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar1 + 8) + 0x5d4)))
  {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar1 + 0x9c),lVar1 + 0x294,local_70,lVar7,uVar6);
    FUN_ffffffff80eccfe0(lVar1,local_70);
  }
LAB_ffffffff809f06ec:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar4;
}

