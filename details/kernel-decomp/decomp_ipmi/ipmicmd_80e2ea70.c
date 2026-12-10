// ipmicmd_80e2ea70 @ ffffffff80e2ea70  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_80e2ea70(undefined8 param_1,long *param_2,int *param_3)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  ulong uVar4;
  void *__ptr;
  undefined4 uVar5;
  ulong __size;
  undefined8 *in_GS_OFFSET;
  uint local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar4 = 0x16;
  __size = (ulong)*(uint *)(param_2 + 1);
  if (*param_2 == 0) {
    if (__size != 0) goto LAB_ffffffff80e2eb9b;
LAB_ffffffff80e2eae1:
    uVar5 = 0;
    __ptr = (void *)0x0;
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 1)) goto LAB_ffffffff80e2eb9b;
    if (__size == 0) goto LAB_ffffffff80e2eae1;
    __ptr = malloc(__size);
    if (__ptr == (void *)0x0) {
      uVar4 = 0x23;
      goto LAB_ffffffff80e2eb9b;
    }
    uVar5 = (undefined4)param_2[1];
  }
  iVar3 = FUN_ffffffff80e2e540(__ptr,uVar5,&local_3c);
  if (iVar3 < 0) goto LAB_ffffffff80e2eb6d;
  lVar1 = *param_2;
  if (lVar1 == 0) {
LAB_ffffffff80e2eb38:
    lVar1 = param_2[2];
    if (lVar1 == 0) {
LAB_ffffffff80e2eb6d:
      *param_3 = iVar3;
      uVar4 = 0;
    }
    else {
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar4 = copyout(&local_3c,lVar1,4);
      if ((int)uVar4 == 0) goto LAB_ffffffff80e2eb6d;
    }
    if (__ptr == (void *)0x0) goto LAB_ffffffff80e2eb9b;
  }
  else {
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar4 = copyout(__ptr,lVar1,(ulong)local_3c << 6);
    if ((int)uVar4 == 0) goto LAB_ffffffff80e2eb38;
  }
  uVar4 = uVar4 & 0xffffffff;
  free(__ptr);
LAB_ffffffff80e2eb9b:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar4;
}

