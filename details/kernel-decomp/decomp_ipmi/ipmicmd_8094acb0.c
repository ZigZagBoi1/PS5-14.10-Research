// ipmicmd_8094acb0 @ ffffffff8094acb0  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_8094acb0(ulong param_1,long *param_2,int *param_3)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  ulong uVar4;
  void *__ptr;
  ulong __size;
  undefined4 uVar5;
  undefined8 *in_GS_OFFSET;
  uint local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_3c = 0;
  uVar4 = 0x16;
  __size = (ulong)*(uint *)(param_2 + 1);
  if (*param_2 == 0) {
    if (__size != 0) goto LAB_ffffffff8094ade9;
LAB_ffffffff8094ad31:
    uVar5 = 0;
    __ptr = (void *)0x0;
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 1)) goto LAB_ffffffff8094ade9;
    if (__size == 0) goto LAB_ffffffff8094ad31;
    param_1 = param_1 & 0xffffffff;
    __ptr = malloc(__size);
    if (__ptr == (void *)0x0) {
      uVar4 = 0x23;
      goto LAB_ffffffff8094ade9;
    }
    uVar5 = (undefined4)param_2[1];
  }
  iVar3 = FUN_ffffffff8094a610(param_1,__ptr,uVar5,&local_3c);
  if (iVar3 < 0) goto LAB_ffffffff8094adbf;
  lVar1 = *param_2;
  if (lVar1 == 0) {
LAB_ffffffff8094ad8a:
    lVar1 = param_2[2];
    if (lVar1 == 0) {
LAB_ffffffff8094adbf:
      *param_3 = iVar3;
      uVar4 = 0;
    }
    else {
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar4 = copyout(&local_3c,lVar1,4);
      if ((int)uVar4 == 0) goto LAB_ffffffff8094adbf;
    }
    if (__ptr == (void *)0x0) goto LAB_ffffffff8094ade9;
  }
  else {
    uVar4 = (ulong)local_3c;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar4 = copyout(__ptr,lVar1,uVar4 * 0x30);
    if ((int)uVar4 == 0) goto LAB_ffffffff8094ad8a;
  }
  uVar4 = uVar4 & 0xffffffff;
  free(__ptr);
LAB_ffffffff8094ade9:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar4;
}

