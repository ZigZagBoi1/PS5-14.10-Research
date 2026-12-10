// ipmicmd_80948c60 @ ffffffff80948c60  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_80948c60(undefined4 param_1,undefined8 *param_2,undefined4 *param_3)

{
  undefined8 uVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  undefined8 *in_GS_OFFSET;
  ulong local_830;
  long local_828 [2];
  undefined1 local_818 [2016];
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar1 = *param_2;
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
  iVar3 = copyin(uVar1,&local_830,8);
  if (iVar3 == 0) {
    if (local_830 < 0x7e8) {
      printf("[IPMIMGR](%d):ERROR: ",0x26d);
      printf("syscallGetSessionInfo(), infoSize_ks=%zu\n",local_830);
      iVar3 = 0x16;
    }
    else {
      iVar4 = ipmi_acquire_kid(param_1,0x8002,local_828,0x7ffffff);
      if (iVar4 == 0) {
        bzero(local_828 + 1,0x7e8);
        local_828[1] = 0x7e8;
        FUN_ffffffff80b67ac0(local_818,*(undefined8 *)(local_828[0] + 0x18),0x20);
        FUN_ffffffff80948480(*(undefined8 *)(local_828[0] + 0x28),local_828 + 1);
        iVar3 = 0;
        FUN_ffffffff80817330(param_1,0x8002,0);
        uVar1 = *param_2;
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar4 = copyout(local_828 + 1,uVar1,0x7e8);
        if (iVar4 == 0) {
          *param_3 = 0;
          goto LAB_ffffffff80948de0;
        }
      }
      iVar3 = iVar4;
    }
  }
  else {
    printf("[IPMIMGR](%d):ERROR: ",0x268);
    printf("syscallGetSessionInfo()->copyin()=%d\n",iVar3);
  }
LAB_ffffffff80948de0:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar3;
}

