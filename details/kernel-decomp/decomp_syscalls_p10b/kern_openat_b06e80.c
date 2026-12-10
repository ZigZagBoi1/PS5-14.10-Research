// kern_openat_b06e80 @ ffffffff80b06e80  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/vfs_syscalls.c (inferred from neighbours) */

ulong kern_openat_b06e80(long param_1,undefined4 param_2,undefined8 param_3,undefined4 param_4,
                        uint param_5,uint param_6,undefined4 param_7)

{
  int *piVar1;
  long lVar2;
  long lVar3;
  code *pcVar4;
  int iVar5;
  uint uVar6;
  ulong uVar7;
  undefined8 uVar8;
  long *in_GS_OFFSET;
  int local_15c;
  long local_158;
  uint local_14c;
  undefined **local_148;
  long local_140;
  undefined4 local_138;
  undefined1 local_130 [16];
  undefined1 local_120 [60];
  int local_e4;
  undefined1 local_e0 [32];
  long local_c0;
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar2 = *(long *)(*(long *)(param_1 + 8) + 0x48);
  local_15c = -1;
  lVar3 = *in_GS_OFFSET;
  local_14c = param_5;
  if (((*(byte *)(lVar3 + 0xef) & 1) != 0) &&
     (audit_arg_fflags(param_5), (*(byte *)(lVar3 + 0xef) & 1) != 0)) {
    audit_arg_mode(param_6 & 0xffff);
  }
  __cap_rights_init(0,local_130,0x200000000000400,0);
  if ((param_5 & 0x40000) == 0) {
    uVar8 = 0x200000000000001;
    switch(param_5 & 3) {
    case 0:
      goto switchD_ffffffff80b06f4b_caseD_0;
    case 2:
      FUN_ffffffff804c41a0(local_130,0x200000000000001,0);
      break;
    case 3:
      goto switchD_ffffffff80b06f4b_caseD_3;
    }
    FUN_ffffffff804c41a0(local_130,0x200000000000002,0);
    if ((param_5 & 0x408) == 0) {
      uVar8 = 0x20000000000000c;
      goto switchD_ffffffff80b06f4b_caseD_0;
    }
  }
  else {
    uVar8 = 0x200000000000080;
switchD_ffffffff80b06f4b_caseD_0:
    FUN_ffffffff804c41a0(local_130,uVar8,0);
  }
switchD_ffffffff80b06f4b_caseD_3:
  if ((param_5 & 0x200) != 0) {
    FUN_ffffffff804c41a0(local_130,0x200000000000040,0);
  }
  if ((param_5 & 0x400) != 0) {
    FUN_ffffffff804c41a0(local_130,0x200000000000200,0);
  }
  if ((char)param_5 < '\0') {
    FUN_ffffffff804c41a0(local_130,0x200000000000100,0);
  }
  if ((param_5 & 0x30) != 0) {
    FUN_ffffffff804c41a0(local_130,0x200000000010000,0);
  }
  uVar7 = 0x16;
  if ((param_5 & 0x40000) == 0) {
    if ((param_5 & 3) == 3) goto LAB_ffffffff80b0707d;
    param_5 = param_5 + 1;
    local_14c = param_5;
  }
  else if ((param_5 & 3) != 0) goto LAB_ffffffff80b0707d;
  uVar7 = FUN_ffffffff8093a930(param_1,&local_158,5,param_7);
  if ((int)uVar7 != 0) goto LAB_ffffffff80b0707d;
  *(uint *)(local_158 + 0x24) = param_5 & 0x510cf;
  uVar6 = *(uint *)(lVar2 + 0x30);
  NDINIT_ALL(local_120,0,0x4000040,param_4,param_3,param_2,0,local_130,param_1);
  *(undefined4 *)(param_1 + 0xf0) = 0xffffffff;
  *(long *)(param_1 + 0x5a0) = local_158;
  uVar7 = vn_open(local_120,&local_14c,~uVar6 & param_6 & 0xdff);
  *(undefined8 *)(param_1 + 0x5a0) = 0;
  iVar5 = (int)uVar7;
  if (iVar5 == 0) {
    *(undefined4 *)(param_1 + 0xf0) = 0;
    FUN_ffffffff8093d7e0(local_158,param_6,param_3,param_4);
    NDFREE(local_120,0xffffffdf);
    *(long *)(local_158 + 0x18) = local_c0;
    if (*(undefined **)(local_158 + 8) == PTR_PTR_ffffffff81c95198) {
      *(undefined4 *)(local_158 + 0x2c) = 1;
      maybe_finit(local_158,*(uint *)(local_158 + 0x24) & 0x4000 | local_14c & 0x510cf,1,local_c0,
                  &PTR_thunk_FUN_ffffffff808ba180_ffffffff82436a10);
    }
    local_148 = &PTR_s_vop_unlock_ffffffff81d1d448;
    local_140 = local_c0;
    local_138 = 0;
    VOP_UNLOCK_APV(*(undefined8 *)(local_c0 + 8),&local_148);
    lVar2 = local_158;
    if ((local_14c & 0x400) != 0) {
      uVar8 = *(undefined8 *)(param_1 + 0x140);
      pcVar4 = *(code **)(*(long *)(local_158 + 8) + 0x10);
      if (9 < ((ulong)((long)&LAB_ffffffff80475f38 + -(long)pcVar4) >> 3 | -(long)pcVar4 << 0x3d)) {
        acl_free(&DAT_ffffffff8278f340,pcVar4,uVar8);
      }
      uVar7 = (*pcVar4)(lVar2,0,uVar8,param_1);
LAB_ffffffff80b072b0:
      if ((int)uVar7 != 0) goto LAB_ffffffff80b0736f;
    }
LAB_ffffffff80b072b8:
    if (local_15c == -1) {
      uVar6 = finstall(param_1,local_158,&local_15c,local_14c,0);
      if (uVar6 != 0) {
        uVar7 = (ulong)uVar6;
        FUN_ffffffff80939580(local_e0);
        goto LAB_ffffffff80b0736f;
      }
    }
    else {
      FUN_ffffffff80939580(local_e0);
    }
    LOCK();
    piVar1 = (int *)(local_158 + 0x28);
    iVar5 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar5 == 1) {
      _fdrop(local_158,param_1);
    }
    *(long *)(param_1 + 0x408) = (long)local_15c;
    iVar5 = FUN_ffffffff80d2f940();
    uVar7 = 0;
    if (iVar5 != 0) {
      FUN_ffffffff803012e0(*(undefined8 *)(param_1 + 8),local_15c,*(long *)(local_158 + 0x58) + 4);
      uVar7 = 0;
    }
  }
  else {
    if ((iVar5 == 6) && (*(undefined **)(local_158 + 8) != PTR_PTR_ffffffff81c95198))
    goto LAB_ffffffff80b072b8;
    if ((local_e4 == 0) && (((iVar5 == 0x13 || (iVar5 == 6)) && (-1 < *(int *)(param_1 + 0xf0))))) {
      uVar7 = FUN_ffffffff8093c540
                        (param_1,lVar2,*(int *)(param_1 + 0xf0),local_14c,uVar7 & 0xffffffff,
                         &local_15c);
      goto LAB_ffffffff80b072b0;
    }
LAB_ffffffff80b0736f:
    LOCK();
    piVar1 = (int *)(local_158 + 0x28);
    iVar5 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar5 == 1) {
      uVar7 = uVar7 & 0xffffffff;
      _fdrop(local_158,param_1);
    }
  }
LAB_ffffffff80b0707d:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return uVar7;
}

