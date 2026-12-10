// ipmicmd_80949570 @ ffffffff80949570  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_80949570(undefined4 param_1,long *param_2,int *param_3)

{
  code *pcVar1;
  uint uVar2;
  ulong uVar3;
  void *__ptr;
  int iVar4;
  ulong __size;
  long lVar5;
  undefined8 *in_GS_OFFSET;
  long local_48;
  uint local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar3 = 0x16;
  __size = (ulong)*(uint *)(param_2 + 1);
  if (*param_2 == 0) {
    if (__size != 0) goto LAB_ffffffff8094976e;
LAB_ffffffff809495e9:
    __ptr = (void *)0x0;
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 1)) goto LAB_ffffffff8094976e;
    if (__size == 0) goto LAB_ffffffff809495e9;
    __ptr = malloc(__size);
    if (__ptr == (void *)0x0) {
      uVar3 = 0x23;
      goto LAB_ffffffff8094976e;
    }
  }
  uVar3 = ipmi_acquire_kid(param_1,0x8001,&local_48,0x7ffffff);
  if ((int)uVar3 == 0) {
    local_3c = 0;
    iVar4 = 0;
    FUN_ffffffff80e78f30(local_48 + 0x28,0,0,0);
    lVar5 = *(long *)(local_48 + 0x60);
    if (lVar5 != 0) {
      iVar4 = 0;
      uVar2 = 0;
      do {
        iVar4 = iVar4 + 1;
        if ((ulong)((long)iVar4 * 0x7e8) <= (ulong)*(uint *)(param_2 + 1)) {
          *(undefined8 *)((long)__ptr + (ulong)uVar2 * 0x7e8) = 0x7e8;
          FUN_ffffffff80b67ac0
                    ((long)__ptr + (ulong)uVar2 * 0x7e8 + 8,*(undefined8 *)(local_48 + 0x18),0x20);
          FUN_ffffffff80948480(lVar5,(void *)((ulong)local_3c * 0x7e8 + (long)__ptr));
          uVar2 = local_3c + 1;
          local_3c = uVar2;
        }
        lVar5 = *(long *)(lVar5 + 0x28);
      } while (lVar5 != 0);
    }
    FUN_ffffffff80e798b0(local_48 + 0x28,0,0);
    FUN_ffffffff80817330(param_1,0x8001,0);
    lVar5 = *param_2;
    if (lVar5 == 0) {
LAB_ffffffff8094970c:
      lVar5 = param_2[2];
      if (lVar5 == 0) {
        uVar3 = 0;
      }
      else {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        uVar3 = copyout(&local_3c,lVar5,4);
      }
      goto LAB_ffffffff80949748;
    }
    uVar3 = (ulong)local_3c;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar3 = copyout(__ptr,lVar5,uVar3 * 0x7e8);
    if ((int)uVar3 == 0) goto LAB_ffffffff8094970c;
LAB_ffffffff80949750:
    uVar3 = uVar3 & 0xffffffff;
    free(__ptr);
  }
  else {
    iVar4 = 0;
LAB_ffffffff80949748:
    if (__ptr != (void *)0x0) goto LAB_ffffffff80949750;
  }
  if ((int)uVar3 == 0) {
    uVar3 = 0;
    *param_3 = iVar4;
  }
LAB_ffffffff8094976e:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

