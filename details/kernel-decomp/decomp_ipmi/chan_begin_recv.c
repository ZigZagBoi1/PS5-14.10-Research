// chan_begin_recv @ ffffffff805a9600  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
chan_begin_recv(ulong param_1,ulong param_2,undefined8 param_3,long *param_4,long *param_5,
               undefined4 param_6,undefined4 param_7)

{
  int *piVar1;
  int iVar2;
  code *pcVar3;
  uint uVar4;
  undefined8 uVar5;
  ulong uVar6;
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
    if ((*(int *)(local_40 + 0x70) == -1) && (*(long *)(local_40 + 0x88) != 0)) {
      *(undefined4 *)(local_40 + 0x70) = *(undefined4 *)(*in_GS_OFFSET + 0x9c);
    }
    else {
      uVar5 = FUN_ffffffff805a87f0(local_40,2,param_2,param_3,param_6,param_7,"IpmRcv");
      if ((int)uVar5 != 0) goto LAB_ffffffff805a97ab;
    }
    uVar6 = FUN_ffffffff805a7cd0(local_40 + 0x90);
    if (param_2 < uVar6) {
      FUN_ffffffff805a90e0();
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
      uVar5 = 0x59;
      if (1 < uVar4) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a00fa0(0xffffffff805a973a,(long)(int)param_1);
        FUN_ffffffff80ec8050(0x9c,"beginReceiveChannel()->releaseKid(0x%08x)",param_1 & 0xffffffff);
                    /* WARNING: Does not return */
        pcVar3 = (code *)invalidInstructionException();
        (*pcVar3)();
      }
    }
    else {
      FUN_ffffffff80e798b0(local_40 + 0x28,0,0);
      LOCK();
      piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar2 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
      if (iVar2 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
      }
      if (*(long *)(local_40 + 0x90) == 0) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a00fa0(0xffffffff805a97d1,param_2);
        FUN_ffffffff80ec8050(0x98,"getChannelBufHeadData(%zu) failed",param_2);
                    /* WARNING: Does not return */
        pcVar3 = (code *)invalidInstructionException();
        (*pcVar3)();
      }
      *param_4 = *(long *)(local_40 + 0x90);
      *param_5 = local_40;
      uVar5 = 0;
    }
  }
LAB_ffffffff805a97ab:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar5;
}

