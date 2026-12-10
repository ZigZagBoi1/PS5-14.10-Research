// ipmicmd_80948070 @ ffffffff80948070  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_80948070(undefined4 param_1,undefined8 *param_2,undefined4 *param_3)

{
  undefined8 uVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  undefined8 *in_GS_OFFSET;
  ulong local_b8;
  long local_b0;
  undefined1 local_a8 [8];
  undefined4 local_a0;
  undefined4 local_9c;
  undefined1 local_98 [32];
  undefined8 local_78;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined4 local_40;
  undefined4 local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar1 = *param_2;
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
  iVar3 = copyin(uVar1,&local_b8,8);
  if (iVar3 == 0) {
    if (local_b8 < 0x70) {
      printf("[IPMIMGR](%d):ERROR: ",0x17f);
      printf("syscallGetServerInfo(), infoSize_ks=%zu\n",local_b8);
      iVar3 = 0x16;
    }
    else {
      iVar4 = ipmi_acquire_kid(param_1,0x8001,&local_b0,0x7ffffff);
      if (iVar4 == 0) {
        bzero(local_a8,0x70);
        local_a0 = *(undefined4 *)(local_b0 + 8);
        local_9c = *(undefined4 *)(local_b0 + 0x10);
        FUN_ffffffff80b67ac0(local_98,*(undefined8 *)(local_b0 + 0x18),0x20);
        iVar3 = 0;
        FUN_ffffffff80e78f30(local_b0 + 0x28,0,0,0);
        local_78 = *(undefined8 *)(local_b0 + 0x48);
        local_70 = *(undefined4 *)(local_b0 + 0x70);
        local_6c = *(undefined4 *)(local_b0 + 0x74);
        local_68 = *(undefined4 *)(local_b0 + 0x78);
        local_64 = *(undefined4 *)(local_b0 + 0x7c);
        local_60 = *(undefined8 *)(local_b0 + 0x80);
        local_58 = *(undefined8 *)(local_b0 + 0x88);
        local_50 = *(undefined8 *)(local_b0 + 0x90);
        local_48 = *(undefined8 *)(local_b0 + 0x98);
        FUN_ffffffff80e798b0(local_b0 + 0x28,0,0);
        FUN_ffffffff80e78f30(local_b0 + 0xa0,0,0,0);
        local_40 = *(undefined4 *)(local_b0 + 0xe0);
        local_3c = *(undefined4 *)(local_b0 + 0xe4);
        FUN_ffffffff80e798b0(local_b0 + 0xa0,0,0);
        FUN_ffffffff80817330(param_1,0x8001,0);
        uVar1 = *param_2;
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar4 = copyout(local_a8,uVar1,0x70);
        if (iVar4 == 0) {
          *param_3 = 0;
          goto LAB_ffffffff80948294;
        }
      }
      iVar3 = iVar4;
    }
  }
  else {
    printf("[IPMIMGR](%d):ERROR: ",0x17a);
    printf("syscallGetServerInfo()->copyin()=%d\n",iVar3);
  }
LAB_ffffffff80948294:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar3;
}

