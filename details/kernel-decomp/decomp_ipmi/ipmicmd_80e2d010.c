// ipmicmd_80e2d010 @ ffffffff80e2d010  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80e2d010(undefined8 param_1,long param_2,int *param_3)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  void *__ptr;
  undefined4 uVar7;
  ulong __size;
  undefined8 *in_GS_OFFSET;
  uint local_40;
  undefined1 local_3c [4];
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar6 = 0x16;
  if (*(long *)(param_2 + 8) == 0) goto LAB_ffffffff80e2d15b;
  __size = (ulong)*(uint *)(param_2 + 0x18);
  if (*(long *)(param_2 + 0x10) == 0) {
    if (__size != 0) goto LAB_ffffffff80e2d15b;
LAB_ffffffff80e2d092:
    uVar7 = 0;
    __ptr = (void *)0x0;
  }
  else {
    if (0x7000 < *(uint *)(param_2 + 0x18)) goto LAB_ffffffff80e2d15b;
    if (__size == 0) goto LAB_ffffffff80e2d092;
    __ptr = malloc(__size);
    if (__ptr == (void *)0x0) {
      uVar6 = 0x23;
      goto LAB_ffffffff80e2d15b;
    }
    uVar7 = *(undefined4 *)(param_2 + 0x18);
  }
  iVar3 = FUN_ffffffff80e2cc60(local_3c,__ptr,uVar7,&local_40);
  if (iVar3 < 0) {
    iVar5 = iVar3;
LAB_ffffffff80e2d143:
    *param_3 = iVar5;
    if (__ptr != (void *)0x0) goto LAB_ffffffff80e2d14a;
  }
  else {
    uVar6 = *(undefined8 *)(param_2 + 8);
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar4 = copyout(local_3c,uVar6,4);
    iVar5 = -0x7ff1ffdf;
    if (iVar4 != 0) goto LAB_ffffffff80e2d143;
    lVar1 = *(long *)(param_2 + 0x10);
    if (lVar1 == 0) {
LAB_ffffffff80e2d17b:
      lVar1 = *(long *)(param_2 + 0x20);
      iVar5 = iVar3;
      if (lVar1 != 0) {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar4 = copyout(&local_40,lVar1,4);
        iVar5 = -0x7ff1ffdf;
        if (iVar4 == 0) {
          iVar5 = iVar3;
        }
      }
      goto LAB_ffffffff80e2d143;
    }
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar5 = copyout(__ptr,lVar1,(ulong)local_40 * 0x70);
    if (iVar5 == 0) goto LAB_ffffffff80e2d17b;
    *param_3 = -0x7ff1ffdf;
LAB_ffffffff80e2d14a:
    free(__ptr);
  }
  uVar6 = 0;
LAB_ffffffff80e2d15b:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar6;
}

