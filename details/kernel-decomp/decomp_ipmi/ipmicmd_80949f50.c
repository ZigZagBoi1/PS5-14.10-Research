// ipmicmd_80949f50 @ ffffffff80949f50  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_80949f50(long *param_1,int *param_2)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  void *__ptr;
  long lVar4;
  long *plVar5;
  ulong uVar6;
  int iVar7;
  undefined8 *in_GS_OFFSET;
  uint local_3c;
  long local_38;
  
  iVar3 = 0x16;
  local_38 = __stack_chk_guard;
  uVar6 = (ulong)*(uint *)(param_1 + 1);
  if (*param_1 == 0) {
    if (uVar6 != 0) goto LAB_ffffffff8094a16f;
LAB_ffffffff80949fc7:
    __ptr = (void *)0x0;
  }
  else {
    if (0x100000 < *(uint *)(param_1 + 1)) goto LAB_ffffffff8094a16f;
    if (uVar6 == 0) goto LAB_ffffffff80949fc7;
    __ptr = malloc(uVar6);
    if (__ptr == (void *)0x0) {
      iVar3 = 0x23;
      goto LAB_ffffffff8094a16f;
    }
  }
  local_3c = 0;
  lVar4 = 0;
  FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
  iVar7 = 0;
  plVar5 = *(long **)(DAT_ffffffff8277e218 + 0x38);
  if (plVar5 != (long *)0x0) {
    iVar7 = 0;
    uVar6 = 0;
    do {
      iVar7 = iVar7 + 1;
      if ((ulong)((long)iVar7 * 0x50) <= (ulong)*(uint *)(param_1 + 1)) {
        lVar4 = uVar6 * 0x50;
        *(undefined4 *)((long)__ptr + lVar4) = *(undefined4 *)((long)plVar5 + 0x14);
        *(int *)((long)__ptr + lVar4 + 4) = (int)plVar5[3];
        *(int *)((long)__ptr + lVar4 + 8) = (int)plVar5[4];
        *(undefined4 *)((long)__ptr + lVar4 + 0xc) = *(undefined4 *)((long)plVar5 + 0x24);
        *(int *)((long)__ptr + lVar4 + 0x30) = (int)plVar5[9];
        *(undefined4 *)((long)__ptr + lVar4 + 0x34) = *(undefined4 *)((long)plVar5 + 0x4c);
        *(long *)((long)__ptr + lVar4 + 0x38) = plVar5[10];
        *(long *)((long)__ptr + lVar4 + 0x40) = plVar5[0xb];
        *(int *)((long)__ptr + lVar4 + 0x48) = (int)plVar5[0xc];
        *(undefined4 *)((long)__ptr + lVar4 + 0x4c) = *(undefined4 *)((long)plVar5 + 100);
        *(undefined4 *)((long)__ptr + lVar4) = *(undefined4 *)((long)plVar5 + 0x14);
        FUN_ffffffff80b67ac0((long)__ptr + lVar4 + 0x10,plVar5 + 5,0x20);
        local_3c = (int)uVar6 + 1;
        uVar6 = (ulong)local_3c;
      }
      plVar5 = (long *)*plVar5;
    } while (plVar5 != (long *)0x0);
    lVar4 = uVar6 * 0x50;
  }
  FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
  lVar1 = *param_1;
  if (lVar1 == 0) {
LAB_ffffffff8094a10b:
    lVar4 = param_1[2];
    iVar3 = 0;
    if (lVar4 != 0) {
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      iVar3 = copyout(&local_3c,lVar4,4);
    }
    if (__ptr != (void *)0x0) goto LAB_ffffffff8094a147;
  }
  else {
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar3 = copyout(__ptr,lVar1,lVar4);
    if (iVar3 == 0) goto LAB_ffffffff8094a10b;
LAB_ffffffff8094a147:
    free(__ptr);
  }
  if (iVar3 == 0) {
    *param_2 = iVar7;
    iVar3 = 0;
  }
LAB_ffffffff8094a16f:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar3;
}

