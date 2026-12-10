// chan_end_recv @ ffffffff805a9900  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 chan_end_recv(long param_1,long param_2)

{
  int *piVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  code *pcVar5;
  uint uVar6;
  long *in_GS_OFFSET;
  
  lVar3 = *in_GS_OFFSET;
  if (*(int *)(param_1 + 0x70) != *(int *)(lVar3 + 0x9c)) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710
              (0xffffffff805a99ba,(long)*(int *)(param_1 + 0x70),(long)*(int *)(lVar3 + 0x9c));
    FUN_ffffffff80ec8050
              (0xa8,"pChannelObject->channelCB.curProcTid(%d) != curthread->td_tid(%d)",
               *(undefined4 *)(param_1 + 0x70),*(undefined4 *)(lVar3 + 0x9c));
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  lVar4 = *(long *)(param_2 + 0x10);
  lVar3 = param_1 + 0x28;
  FUN_ffffffff805a7b90(param_1 + 0x90);
  LOCK();
  *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
  UNLOCK();
  FUN_ffffffff80e78f30(lVar3,0,0,0);
  *(long *)(param_1 + 0x88) = *(long *)(param_1 + 0x88) - lVar4;
  FUN_ffffffff805a90e0(lVar3);
  FUN_ffffffff80e798b0(lVar3,0,0);
  LOCK();
  piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
  iVar2 = *piVar1;
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (iVar2 == -0x7fffffff) {
    FUN_ffffffff808c3e40();
  }
  iVar2 = *(int *)(param_1 + 8);
  uVar6 = ipmi_release_kid(iVar2,0x8008,0);
  if (1 < uVar6) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00fa0(0xffffffff805a99f5,(long)iVar2);
    FUN_ffffffff80ec8050(0xac,"endReceiveChannel()->releaseKid(0x%08x)",iVar2);
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  return 0;
}

