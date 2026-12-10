// ipmicmd_80949da0 @ ffffffff80949da0  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_80949da0(undefined4 param_1,long *param_2,undefined4 *param_3)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  void *__ptr;
  ulong uVar6;
  undefined8 *in_GS_OFFSET;
  long local_48;
  undefined4 local_40;
  uint local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_40 = 0;
  uVar5 = 0x16;
  uVar6 = (ulong)*(uint *)(param_2 + 1);
  if (*param_2 == 0) {
    if (uVar6 != 0) goto LAB_ffffffff80949e41;
LAB_ffffffff80949e10:
    __ptr = (void *)0x0;
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 1)) goto LAB_ffffffff80949e41;
    if (uVar6 == 0) goto LAB_ffffffff80949e10;
    __ptr = malloc(uVar6);
    if (__ptr == (void *)0x0) {
      uVar5 = 0x23;
      goto LAB_ffffffff80949e41;
    }
  }
  uVar5 = ipmi_acquire_kid(param_1,0x8002,&local_48,0x7ffffff);
  if ((int)uVar5 == 0) {
    local_3c = 0;
    local_40 = 0;
    FUN_ffffffff80949940
              (*(undefined8 *)(local_48 + 0x28),*(undefined8 *)(local_48 + 0x18),__ptr,
               (int)param_2[1],&local_3c,&local_40);
    FUN_ffffffff80817330(param_1,0x8002,0);
    lVar1 = *param_2;
    if (lVar1 == 0) {
LAB_ffffffff80949f0a:
      uVar5 = 0;
      lVar1 = param_2[2];
      if (lVar1 != 0) {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        uVar5 = copyout(&local_3c,lVar1,4);
      }
      goto LAB_ffffffff80949e2d;
    }
    uVar5 = (ulong)local_3c;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar4 = copyout(__ptr,lVar1,uVar5 * 0x50);
    uVar6 = (ulong)uVar4;
    if (uVar4 == 0) goto LAB_ffffffff80949f0a;
LAB_ffffffff80949ee4:
    free(__ptr);
    iVar3 = (int)uVar6;
    uVar5 = uVar6;
  }
  else {
LAB_ffffffff80949e2d:
    iVar3 = (int)uVar5;
    uVar6 = uVar5 & 0xffffffff;
    if (__ptr != (void *)0x0) goto LAB_ffffffff80949ee4;
  }
  if (iVar3 == 0) {
    *param_3 = local_40;
    uVar5 = 0;
  }
LAB_ffffffff80949e41:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar5;
}

