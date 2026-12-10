// ipmicmd_80948e10 @ ffffffff80948e10  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80948e10(ulong param_1,undefined8 *param_2,undefined4 *param_3)

{
  code *pcVar1;
  undefined8 uVar2;
  undefined8 *in_GS_OFFSET;
  long local_a8;
  undefined4 local_a0;
  undefined4 local_9c;
  undefined4 local_98;
  undefined1 local_94 [32];
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar2 = ipmi_acquire_kid(param_1,0x8008,&local_a8,0x7ffffff);
  if ((int)uVar2 == 0) {
    bzero(&local_a0,0x68);
    local_a0 = *(undefined4 *)(local_a8 + 8);
    local_9c = *(undefined4 *)(local_a8 + 0x10);
    FUN_ffffffff80b67ac0(local_94,*(undefined8 *)(local_a8 + 0x18),0x20);
    FUN_ffffffff80e78f30(local_a8 + 0x28,0,0,0);
    local_98 = *(undefined4 *)(local_a8 + 0x74);
    local_74 = *(undefined4 *)(local_a8 + 0x68);
    local_70 = *(undefined4 *)(local_a8 + 0x6c);
    local_6c = *(undefined4 *)(local_a8 + 0x70);
    local_68 = *(undefined4 *)(local_a8 + 0x78);
    local_60 = *(undefined8 *)(local_a8 + 0x80);
    local_58 = *(undefined8 *)(local_a8 + 0x88);
    local_50 = *(undefined8 *)(local_a8 + 0xa8);
    local_48 = *(undefined4 *)(local_a8 + 0xa0);
    local_44 = *(undefined4 *)(local_a8 + 0xa4);
    local_40 = *(undefined4 *)(local_a8 + 0xb0);
    local_3c = *(undefined4 *)(local_a8 + 0xb4);
    FUN_ffffffff80e798b0(local_a8 + 0x28,0,0);
    FUN_ffffffff80817330(param_1 & 0xffffffff,0x8008,0);
    uVar2 = *param_2;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar2 = copyout(&local_a0,uVar2,0x68);
    if ((int)uVar2 == 0) {
      uVar2 = 0;
      *param_3 = 0;
    }
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

