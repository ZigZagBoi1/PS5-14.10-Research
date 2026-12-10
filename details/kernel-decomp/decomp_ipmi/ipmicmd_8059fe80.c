// ipmicmd_8059fe80 @ ffffffff8059fe80  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_8059fe80(undefined8 param_1,int param_2,undefined4 *param_3)

{
  int *piVar1;
  long lVar2;
  code *pcVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined8 *puVar10;
  int iVar11;
  uint uVar12;
  long *in_GS_OFFSET;
  long local_78;
  ushort local_70;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_58 = 0;
  iVar5 = ipmi_acquire_kid(param_2,0x8004,&local_60,0x3ffffff);
  if (iVar5 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    LOCK();
    *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
    UNLOCK();
    FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar2 = *(long *)(local_60 + 0x28);
    if (*(long *)(lVar2 + 0x460) == 0) {
      uVar8 = 0xffffffff;
    }
    else {
      uVar8 = *(undefined4 *)(*(long *)(lVar2 + 0x460) + 8);
    }
    uVar9 = *(undefined4 *)(lVar2 + 0x38);
    uVar12 = *(uint *)(lVar2 + 0x20);
    if ((uVar12 & 0x40) == 0) {
      if ((uVar12 & 0x2000000) != 0) {
        for (puVar10 = *(undefined8 **)(DAT_ffffffff8277e218 + 0x38); puVar10 != (undefined8 *)0x0;
            puVar10 = (undefined8 *)*puVar10) {
          if (((*(int *)(puVar10 + 3) == param_2) &&
              (*(int *)((long)puVar10 + 0x1c) == *(int *)(local_60 + 0x20))) &&
             ((*(uint *)((long)puVar10 + 0x14) & 0x1500) == 0)) {
            *(uint *)((long)puVar10 + 0x14) = *(uint *)((long)puVar10 + 0x14) | 0x1000;
            goto LAB_ffffffff8059ff9e;
          }
        }
      }
      bVar4 = false;
      local_78 = 0x3030001;
      iVar6 = 0x10;
    }
    else {
      *(uint *)(lVar2 + 0x20) = uVar12 | 0x10;
      puVar10 = *(undefined8 **)(local_60 + 0x28);
LAB_ffffffff8059ff9e:
      FUN_ffffffff80e329f0(puVar10);
      iVar6 = 0;
      bVar4 = true;
      uVar12 = 0;
      local_78 = 0x3030000;
    }
    FUN_ffffffff80e798b0(*(undefined8 *)(local_60 + 0x28),0,0);
    FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
    LOCK();
    piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar11 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar11 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    iVar11 = 0;
    FUN_ffffffff80817330(param_2,0x8004,0);
    if (bVar4) {
      *param_3 = 0;
      iVar6 = iVar11;
      goto LAB_ffffffff805a016e;
    }
  }
  else {
    iVar11 = -0x5ffdfce1;
    local_78 = 0x3030000;
    uVar8 = 0xffffffff;
    uVar12 = 0;
    uVar9 = 0xffffffff;
    iVar6 = iVar5;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x2712,uVar9,param_2,uVar8,iVar6 + 0x80020000U,local_78,uVar12,&local_58)
  ;
  iVar7 = FUN_ffffffff80d2f940();
  pcVar3 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cde420,DAT_ffffffff83e369a0);
    }
    local_70 = (ushort)uVar9;
    (*pcVar3)(8,2,0x2712,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)local_70 | CONCAT44(uVar8,param_2 << 0x10) & 0xffffffffffff,
              (ulong)(iVar6 + 0x80020000U) | local_78 << 0x20,uVar12);
  }
  if ((iVar5 != 0) && (lVar2 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar2 + 8) + 0x5d4)))
  {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar2 + 0x9c),lVar2 + 0x294,iVar11,local_78,uVar12);
    FUN_ffffffff80eccfe0(lVar2,iVar11);
  }
LAB_ffffffff805a016e:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return iVar6;
}

