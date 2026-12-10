// ipmicmd_80e2cd70 @ ffffffff80e2cd70  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80e2cd70(undefined4 param_1,long *param_2,int *param_3)

{
  uint uVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined8 uVar7;
  void *__ptr;
  void *__ptr_00;
  ulong __size;
  uint uVar8;
  undefined8 *in_GS_OFFSET;
  undefined4 local_40;
  uint local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar7 = 0x16;
  uVar1 = *(uint *)(param_2 + 1);
  __size = (ulong)uVar1;
  if (*param_2 == 0) {
    if (__size != 0) goto LAB_ffffffff80e2cf3c;
    uVar8 = *(uint *)(param_2 + 4);
LAB_ffffffff80e2ce10:
    __ptr = (void *)0x0;
  }
  else {
    if ((0x9600 < uVar1) ||
       (uVar8 = *(uint *)(param_2 + 4), uVar8 < ((uVar1 & 0xffff) / 0x30) * 0x60))
    goto LAB_ffffffff80e2cf3c;
    if (__size == 0) goto LAB_ffffffff80e2ce10;
    __ptr = malloc(__size);
    if (__ptr == (void *)0x0) {
      uVar7 = 0x23;
      goto LAB_ffffffff80e2cf3c;
    }
    uVar8 = *(uint *)(param_2 + 4);
  }
  if (uVar8 == 0) {
    __ptr_00 = (void *)0x0;
LAB_ffffffff80e2ce4f:
    iVar4 = FUN_ffffffff80e2bd90(param_1,__ptr,(int)param_2[1],&local_3c,__ptr_00,&local_40);
    if (iVar4 < 0) {
      iVar6 = iVar4;
LAB_ffffffff80e2cf06:
      *param_3 = iVar6;
      if (__ptr_00 != (void *)0x0) goto LAB_ffffffff80e2cf11;
    }
    else {
      lVar2 = *param_2;
      if (lVar2 != 0) {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar5 = copyout(__ptr,lVar2,(ulong)local_3c * 0x30);
        iVar6 = -0x7ff1ffdf;
        if (iVar5 != 0) goto LAB_ffffffff80e2cf06;
      }
      lVar2 = param_2[3];
      if (lVar2 == 0) {
LAB_ffffffff80e2cf58:
        lVar2 = param_2[2];
        if (lVar2 != 0) {
          FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
          iVar5 = copyout(&local_3c,lVar2,4);
          iVar6 = -0x7ff1ffdf;
          if (iVar5 != 0) goto LAB_ffffffff80e2cf06;
        }
        iVar6 = iVar4;
        if (param_2[5] != 0) {
          iVar5 = FUN_ffffffff80e2cfd0(&local_40);
          iVar6 = -0x7ff1ffdf;
          if (iVar5 == 0) {
            iVar6 = iVar4;
          }
        }
        goto LAB_ffffffff80e2cf06;
      }
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      iVar6 = copyout(__ptr_00,lVar2,local_40);
      if (iVar6 == 0) goto LAB_ffffffff80e2cf58;
      *param_3 = -0x7ff1ffdf;
LAB_ffffffff80e2cf11:
      free(__ptr_00);
    }
    uVar7 = 0;
  }
  else {
    __ptr_00 = malloc((ulong)uVar8);
    if (__ptr_00 != (void *)0x0) goto LAB_ffffffff80e2ce4f;
    uVar7 = 0x23;
  }
  if (__ptr != (void *)0x0) {
    free(__ptr);
  }
LAB_ffffffff80e2cf3c:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar7;
}

