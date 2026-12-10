// chan_end_send @ ffffffff805a9470  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 chan_end_send(long param_1)

{
  int *piVar1;
  int iVar2;
  undefined4 uVar3;
  code *pcVar4;
  uint uVar5;
  int iVar6;
  long lVar7;
  long *in_GS_OFFSET;
  
  lVar7 = *in_GS_OFFSET;
  if (*(int *)(param_1 + 0x70) != *(int *)(lVar7 + 0x9c)) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710
              (0xffffffff805a956a,(long)*(int *)(param_1 + 0x70),(long)*(int *)(lVar7 + 0x9c));
    FUN_ffffffff80ec8050
              (0x8c,"pChannelObject->channelCB.curProcTid(%d) != curthread->td_tid(%d)",
               *(undefined4 *)(param_1 + 0x70),*(undefined4 *)(lVar7 + 0x9c));
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  LOCK();
  *(int *)(lVar7 + 0x5a8) = *(int *)(lVar7 + 0x5a8) + 1;
  UNLOCK();
  lVar7 = param_1 + 0x28;
  FUN_ffffffff80e78f30(lVar7,0,0,0);
  FUN_ffffffff805a90e0(lVar7);
  if (*(long *)(param_1 + 0x88) == 0) {
    iVar6 = -1;
  }
  else {
    iVar6 = *(int *)(param_1 + 0x78);
  }
  FUN_ffffffff80e798b0(lVar7,0,0);
  LOCK();
  piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
  iVar2 = *piVar1;
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (iVar2 == -0x7fffffff) {
    FUN_ffffffff808c3e40();
  }
  iVar2 = *(int *)(param_1 + 8);
  uVar3 = *(undefined4 *)(param_1 + 0x10);
  uVar5 = ipmi_release_kid(iVar2,0x8008,0);
  if (1 < uVar5) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00fa0(0xffffffff805a95a5,(long)iVar2);
    FUN_ffffffff80ec8050(0x90,"endSendChannel()->releaseKid(0x%08x)",iVar2);
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  if (iVar6 != -1) {
    lVar7 = FUN_ffffffff80d917c0();
    if (lVar7 == 0) {
      FUN_ffffffff80a01050();
      FUN_ffffffff80a00f10(0xffffffff805a95d4);
      FUN_ffffffff80ec8050(0x94,"endSendChannel->allocEvent()");
                    /* WARNING: Does not return */
      pcVar4 = (code *)invalidInstructionException();
      (*pcVar4)();
    }
    *(undefined4 *)(lVar7 + 0x10) = 0x10;
    *(undefined4 *)(lVar7 + 0x18) = *(undefined4 *)(param_1 + 8);
    iVar6 = FUN_ffffffff80d922b0(iVar6,lVar7,uVar3);
    if (iVar6 != 0) {
      FUN_ffffffff80d917a0(lVar7);
    }
  }
  return 0;
}

