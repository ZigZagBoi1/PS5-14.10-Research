// chan_begin_send @ ffffffff805a85d0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
chan_begin_send(ulong param_1,ulong param_2,undefined8 param_3,long *param_4,long *param_5,
               undefined4 param_6,undefined4 param_7)

{
  int *piVar1;
  int iVar2;
  code *pcVar3;
  uint uVar4;
  undefined8 uVar5;
  long lVar6;
  long *in_GS_OFFSET;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar5 = ipmi_acquire_kid(param_1,0x8008,&local_40,param_7);
  if ((int)uVar5 == 0) {
    LOCK();
    *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
    UNLOCK();
    FUN_ffffffff80e78f30(local_40 + 0x28,0,0,0);
    if (*(ulong *)(local_40 + 0x80) < param_2) {
      FUN_ffffffff80e798b0(local_40 + 0x28,0,0);
      LOCK();
      piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar2 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
      if (iVar2 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
      }
      uVar4 = ipmi_release_kid(param_1 & 0xffffffff,0x8008,0);
      uVar5 = 0xc;
      if (1 < uVar4) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a00fa0(0xffffffff805a86b0,(long)(int)param_1);
        FUN_ffffffff80ec8050(0x80,"beginSendChannel()->releaseKid(0x%08x)",param_1 & 0xffffffff);
                    /* WARNING: Does not return */
        pcVar3 = (code *)invalidInstructionException();
        (*pcVar3)();
      }
    }
    else {
      if (((*(int *)(local_40 + 0x70) == -1) && (*(int *)(local_40 + 0x68) == 0)) &&
         (param_2 <= *(ulong *)(local_40 + 0x80) - *(long *)(local_40 + 0x88))) {
        *(undefined4 *)(local_40 + 0x70) = *(undefined4 *)(*in_GS_OFFSET + 0x9c);
      }
      else {
        uVar5 = FUN_ffffffff805a87f0(local_40,1,param_2,param_3,param_6,param_7,"IpmSnd");
        if ((int)uVar5 != 0) goto LAB_ffffffff805a8784;
      }
      *(long *)(local_40 + 0x88) = *(long *)(local_40 + 0x88) + param_2;
      FUN_ffffffff80e798b0(local_40 + 0x28,0,0);
      LOCK();
      piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar2 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
      if (iVar2 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
      }
      lVar6 = FUN_ffffffff805a7a60(local_40 + 0x90,param_2);
      if (lVar6 == 0) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a00fa0(0xffffffff805a87c1,param_2);
        FUN_ffffffff80ec8050(0x7c,"allocChannelBuf(%zu) failed",param_2);
                    /* WARNING: Does not return */
        pcVar3 = (code *)invalidInstructionException();
        (*pcVar3)();
      }
      *param_4 = lVar6;
      *param_5 = local_40;
      uVar5 = 0;
    }
  }
LAB_ffffffff805a8784:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar5;
}

