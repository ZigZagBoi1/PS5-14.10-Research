// ipmicmd_80948f90 @ ffffffff80948f90  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_80948f90(undefined4 param_1,long *param_2,int *param_3)

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  void *__ptr;
  long lVar5;
  ulong uVar6;
  long *plVar7;
  int iVar8;
  undefined8 *in_GS_OFFSET;
  long local_48;
  uint local_3c;
  long local_38;
  
  iVar2 = 0x16;
  local_38 = __stack_chk_guard;
  uVar6 = (ulong)*(uint *)(param_2 + 1);
  if (*param_2 == 0) {
    if (uVar6 != 0) goto LAB_ffffffff809491b4;
LAB_ffffffff8094900f:
    __ptr = (void *)0x0;
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 1)) goto LAB_ffffffff809491b4;
    if (uVar6 == 0) goto LAB_ffffffff8094900f;
    __ptr = malloc(uVar6);
    if (__ptr == (void *)0x0) {
      iVar2 = 0x23;
      goto LAB_ffffffff809491b4;
    }
  }
  iVar2 = ipmi_acquire_kid(param_1,0x8001,&local_48,0x7ffffff);
  if (iVar2 == 0) {
    local_3c = 0;
    iVar8 = 0;
    FUN_ffffffff80e78f30(local_48 + 0xa0,0,0,0);
    plVar7 = *(long **)(local_48 + 0xc0);
    if (plVar7 != (long *)0x0) {
      iVar8 = 0;
      uVar3 = 0;
      do {
        iVar8 = iVar8 + 1;
        if ((ulong)((long)iVar8 * 0x50) <= (ulong)*(uint *)(param_2 + 1)) {
          lVar5 = (ulong)uVar3 * 0x50;
          *(undefined4 *)((long)__ptr + lVar5) = *(undefined4 *)((long)plVar7 + 0x14);
          *(int *)((long)__ptr + lVar5 + 4) = (int)plVar7[3];
          *(undefined4 *)((long)__ptr + lVar5 + 8) = 1;
          *(undefined4 *)((long)__ptr + lVar5 + 0xc) = param_1;
          FUN_ffffffff80b67ac0((long)__ptr + lVar5 + 0x10,*(undefined8 *)(local_48 + 0x18),0x20);
          uVar3 = local_3c + 1;
          local_3c = uVar3;
        }
        plVar7 = (long *)*plVar7;
      } while (plVar7 != (long *)0x0);
    }
    if (*(int *)(local_48 + 0xe0) != iVar8) {
      printf("[IPMIMGR](%d):ERROR: ",0x314);
      printf("syscallGetServerWaitingThreadListByServerKid(0x%08x), eventQueueCB.numWaiter(%d) != numWaiter(%d)\n"
             ,param_1,*(undefined4 *)(local_48 + 0xe0),iVar8);
    }
    iVar2 = 0;
    FUN_ffffffff80e798b0(local_48 + 0xa0,0,0);
    FUN_ffffffff80817330(param_1,0x8001,0);
    lVar5 = *param_2;
    if (lVar5 == 0) {
LAB_ffffffff809491ce:
      lVar5 = param_2[2];
      if (lVar5 != 0) {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar2 = copyout(&local_3c,lVar5,4);
      }
      goto LAB_ffffffff80949031;
    }
    uVar6 = (ulong)local_3c;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar4 = copyout(__ptr,lVar5,uVar6 * 0x50);
    if (iVar4 == 0) goto LAB_ffffffff809491ce;
    iVar2 = iVar4;
LAB_ffffffff8094918e:
    free(__ptr);
  }
  else {
    iVar8 = 0;
LAB_ffffffff80949031:
    if (__ptr != (void *)0x0) goto LAB_ffffffff8094918e;
  }
  if (iVar2 == 0) {
    iVar2 = 0;
    *param_3 = iVar8;
  }
LAB_ffffffff809491b4:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar2;
}

