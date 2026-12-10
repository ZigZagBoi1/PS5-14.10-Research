// ipmicmd_804c9370 @ ffffffff804c9370  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_804c9370(long param_1,uint param_2,undefined4 *param_3,undefined4 *param_4)

{
  int *piVar1;
  code *pcVar2;
  int iVar3;
  undefined4 uVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  undefined4 uVar8;
  uint uVar9;
  uint uVar10;
  long *in_GS_OFFSET;
  long local_88;
  long local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_58 = 0;
  iVar3 = ipmi_acquire_kid(param_2,0x8002,&local_60,0x3ffffff);
  if (iVar3 != 0) {
    uVar8 = 0xffffffff;
    local_68 = 0x4440000;
    uVar4 = 0;
    local_88 = 0xa0020320;
    goto LAB_ffffffff804c9694;
  }
  FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
  iVar5 = 0;
  FUN_ffffffff80e2b5f0(param_1,0xc706,0xffffffff,0xffffffff,param_2,0,0,*param_3,&local_58);
  iVar3 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar3 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd5af0,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0xc706,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)(param_2 & 0xffff) << 0x20 | 0xffffffff,0,*param_3);
  }
  FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
  lVar7 = *(long *)(local_60 + 0x28);
  uVar8 = *(undefined4 *)(lVar7 + 0x38);
  if ((*(byte *)(lVar7 + 0x22) & 2) == 0) {
LAB_ffffffff804c960c:
    *param_4 = 0;
    uVar4 = 0;
    local_88 = 0;
    iVar3 = 0;
    lVar7 = *(long *)(local_60 + 0x28);
    local_68 = 0x4440000;
  }
  else {
    if (*(int *)(lVar7 + 0x900) != 0) {
      if ((ulong)*(uint *)(lVar7 + 0x70) != 0) {
        lVar6 = 0;
        do {
          if (*(int *)(lVar7 + 0x618 + lVar6) == *(int *)(param_1 + 0x9c)) {
            if (lVar6 != 0x280) {
              *(undefined4 *)(lVar7 + 0x618 + lVar6) = 0xffffffff;
              lVar7 = *(long *)(local_60 + 0x28);
              if (*(int *)(lVar7 + 0x61c + lVar6) != 0) {
                *(undefined4 *)(lVar7 + 0x608 + lVar6) = 0xffffffff;
                *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x5fc + lVar6) = 0xffffffff;
                *(undefined8 *)(*(long *)(local_60 + 0x28) + 0x600 + lVar6) = 0;
                *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x60c + lVar6) = 0xffffffff;
                *(undefined8 *)(*(long *)(local_60 + 0x28) + 0x610 + lVar6) = 0;
                *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x61c + lVar6) = 0;
                lVar7 = *(long *)(local_60 + 0x28);
              }
            }
            break;
          }
          lVar6 = lVar6 + 0x28;
        } while ((ulong)*(uint *)(lVar7 + 0x70) * 0x28 != lVar6);
      }
      piVar1 = (int *)(lVar7 + 0x900);
      *piVar1 = *piVar1 + -1;
      if ((*piVar1 == 0) &&
         (uVar10 = *(uint *)(*(long *)(local_60 + 0x28) + 0x20), (uVar10 & 0x300) != 0)) {
        iVar5 = (uVar10 >> 5 & 0x10) + 0x50;
      }
      goto LAB_ffffffff804c960c;
    }
    uVar4 = *(undefined4 *)(param_1 + 0x9c);
    iVar5 = 0;
    iVar3 = 0x16;
    local_68 = 0x4440001;
    local_88 = 0xa0020320;
  }
  FUN_ffffffff80e798b0(lVar7,0,0);
  FUN_ffffffff80817330(param_2,0x8002,0);
  if (iVar5 != 0) {
    lVar7 = FUN_ffffffff80d917c0();
    *(int *)(lVar7 + 0x10) = iVar5;
    *(uint *)(lVar7 + 0x18) = param_2;
    iVar5 = FUN_ffffffff80d922b0(uVar8,lVar7,0x3ffffff);
    if (iVar5 != 0) {
      FUN_ffffffff80d917a0(lVar7);
    }
  }
LAB_ffffffff804c9694:
  lVar7 = *in_GS_OFFSET;
  uVar9 = iVar3 + 0x80020000;
  uVar10 = uVar9;
  if (iVar3 == 0) {
    uVar10 = 0;
  }
  FUN_ffffffff80e2b5f0(lVar7,0xc707,uVar8,0xffffffff,param_2,uVar10,local_68,uVar4,&local_58);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd5b10,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0xc707,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              CONCAT44(param_2,uVar8) & 0xffffffffffff | 0xffff0000,(ulong)uVar10 | local_68 << 0x20
              ,uVar4);
  }
  if (iVar3 != 0) {
    FUN_ffffffff80e2b5f0(lVar7,0x470c,uVar8,0xffffffff,param_2,uVar9,local_68,uVar4,&local_58);
    iVar5 = FUN_ffffffff80d2f940();
    pcVar2 = DAT_ffffffff83e369a0;
    if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff81cd5b30,DAT_ffffffff83e369a0);
      }
      (*pcVar2)(8,2,0x470c,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                CONCAT44(param_2,uVar8) & 0xffffffffffff | 0xffff0000,
                (ulong)uVar9 | local_68 << 0x20,uVar4);
    }
  }
  if ((local_88 != 0) &&
     (lVar7 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar7 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar7 + 0x9c),lVar7 + 0x294,local_88,local_68,uVar4);
    FUN_ffffffff80eccfe0(lVar7,local_88);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar3;
}

