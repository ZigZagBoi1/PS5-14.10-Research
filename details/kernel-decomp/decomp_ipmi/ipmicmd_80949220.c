// ipmicmd_80949220 @ ffffffff80949220  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_80949220(undefined4 param_1,long *param_2,int *param_3)

{
  undefined8 *puVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  void *__ptr;
  ulong uVar5;
  long lVar6;
  int iVar7;
  long *plVar8;
  undefined8 *in_GS_OFFSET;
  long local_48;
  uint local_3c;
  long local_38;
  
  iVar3 = 0x16;
  local_38 = __stack_chk_guard;
  uVar5 = (ulong)*(uint *)(param_2 + 1);
  if (*param_2 == 0) {
    if (uVar5 != 0) goto LAB_ffffffff80949512;
LAB_ffffffff80949299:
    __ptr = (void *)0x0;
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 1)) goto LAB_ffffffff80949512;
    if (uVar5 == 0) goto LAB_ffffffff80949299;
    __ptr = malloc(uVar5);
    if (__ptr == (void *)0x0) {
      iVar3 = 0x23;
      goto LAB_ffffffff80949512;
    }
  }
  iVar3 = ipmi_acquire_kid(param_1,0x8008,&local_48,0x7ffffff);
  if (iVar3 == 0) {
    local_3c = 0;
    uVar5 = 0;
    FUN_ffffffff80e78f30(local_48 + 0x28,0,0,0);
    iVar7 = 0;
    plVar8 = *(long **)(local_48 + 0x48);
    if (plVar8 != (long *)0x0) {
      uVar5 = 0;
      iVar7 = 0;
      do {
        iVar7 = iVar7 + 1;
        if ((ulong)((long)iVar7 * 0x50) <= (ulong)*(uint *)(param_2 + 1)) {
          lVar6 = uVar5 * 0x50;
          *(undefined4 *)((long)__ptr + lVar6) = *(undefined4 *)((long)plVar8 + 0x14);
          *(int *)((long)__ptr + lVar6 + 4) = (int)plVar8[3];
          *(undefined4 *)((long)__ptr + lVar6 + 8) = 3;
          *(undefined4 *)((long)__ptr + lVar6 + 0xc) = param_1;
          *(int *)((long)__ptr + lVar6 + 0x30) = (int)plVar8[4];
          FUN_ffffffff80b67ac0((long)__ptr + lVar6 + 0x10,*(undefined8 *)(local_48 + 0x18),0x20);
          local_3c = local_3c + 1;
          uVar5 = (ulong)local_3c;
        }
        plVar8 = (long *)*plVar8;
      } while (plVar8 != (long *)0x0);
    }
    if (*(int *)(local_48 + 0x68) != iVar7) {
      printf("[IPMIMGR](%d):ERROR: ",0x377);
      printf("syscallGetChannelWaitingThreadListByServerKid(0x%08x), channelCB.numSendWaiter(%d) != numWaiter(%d)\n"
             ,param_1,*(undefined4 *)(local_48 + 0x68),iVar7);
    }
    for (puVar1 = *(undefined8 **)(local_48 + 0x58); puVar1 != (undefined8 *)0x0;
        puVar1 = (undefined8 *)*puVar1) {
      iVar7 = iVar7 + 1;
      if ((ulong)((long)iVar7 * 0x50) <= (ulong)*(uint *)(param_2 + 1)) {
        lVar6 = uVar5 * 0x50;
        *(undefined4 *)((long)__ptr + lVar6) = *(undefined4 *)((long)puVar1 + 0x14);
        *(undefined4 *)((long)__ptr + lVar6 + 4) = *(undefined4 *)(puVar1 + 3);
        *(undefined4 *)((long)__ptr + lVar6 + 8) = 4;
        *(undefined4 *)((long)__ptr + lVar6 + 0xc) = param_1;
        *(undefined4 *)((long)__ptr + lVar6 + 0x30) = *(undefined4 *)(puVar1 + 4);
        FUN_ffffffff80b67ac0((long)__ptr + lVar6 + 0x10,*(undefined8 *)(local_48 + 0x18),0x20);
        local_3c = local_3c + 1;
        uVar5 = (ulong)local_3c;
      }
    }
    if (*(int *)(local_48 + 0x6c) != iVar7 - *(int *)(local_48 + 0x68)) {
      printf("[IPMIMGR](%d):ERROR: ",0x392);
      printf("syscallGetChannelWaitingThreadListByServerKid(0x%08x), channelCB.numReceiveWaiter(%d) != numWaiter(%d)\n"
             ,param_1,*(undefined4 *)(local_48 + 0x6c),iVar7 - *(int *)(local_48 + 0x68));
    }
    iVar3 = 0;
    FUN_ffffffff80e798b0(local_48 + 0x28,0,0);
    FUN_ffffffff80817330(param_1,0x8008,0);
    lVar6 = *param_2;
    if (lVar6 == 0) {
LAB_ffffffff8094952d:
      lVar6 = param_2[2];
      if (lVar6 != 0) {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar3 = copyout(&local_3c,lVar6,4);
      }
      goto LAB_ffffffff809492bb;
    }
    uVar5 = (ulong)local_3c;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar4 = copyout(__ptr,lVar6,uVar5 * 0x50);
    if (iVar4 == 0) goto LAB_ffffffff8094952d;
    iVar3 = iVar4;
LAB_ffffffff809494ec:
    free(__ptr);
  }
  else {
    iVar7 = 0;
LAB_ffffffff809492bb:
    if (__ptr != (void *)0x0) goto LAB_ffffffff809494ec;
  }
  if (iVar3 == 0) {
    iVar3 = 0;
    *param_3 = iVar7;
  }
LAB_ffffffff80949512:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar3;
}

