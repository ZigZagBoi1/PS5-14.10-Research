// amd64_syscall @ ffffffff805f8460  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void amd64_syscall(long param_1,int param_2,undefined8 param_3,int param_4)

{
  uint *puVar1;
  ulong *puVar2;
  byte bVar3;
  long lVar4;
  code *pcVar5;
  ulong uVar6;
  long lVar7;
  undefined1 auVar8 [16];
  int iVar9;
  int iVar10;
  uint uVar11;
  long lVar12;
  long lVar13;
  undefined8 uVar14;
  ulong uVar15;
  uint uVar16;
  long in_GS_OFFSET;
  undefined1 auVar17 [16];
  int local_100 [4];
  undefined4 local_f0;
  undefined4 local_e8;
  undefined8 local_d8;
  byte local_a0;
  int local_90 [2];
  long local_88;
  undefined1 local_80 [64];
  undefined4 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  *(int *)(in_GS_OFFSET + 0x50) = *(int *)(in_GS_OFFSET + 0x50) + 1;
  lVar4 = *(long *)(param_1 + 8);
  *(byte *)(param_1 + 0xed) = *(byte *)(param_1 + 0xed) | 0x10;
  *(undefined4 *)(param_1 + 0x240) = 0;
  if (*(int *)(param_1 + 0x418) != *(int *)(lVar4 + 0x20c)) {
    thread_cred_update(param_1);
  }
  uVar16 = *(uint *)(lVar4 + 0xb0) & 0x800;
  if ((uVar16 != 0) || ((*(byte *)(param_1 + 0x2c0) & 4) != 0)) {
    mtx_lock_flags(lVar4 + 0x148,0,0,0);
    *(uint *)(param_1 + 0x2c0) = uVar16 >> 8 | *(uint *)(param_1 + 0x2c0) & 0xfffffffb;
    param_4 = 0;
    mtx_unlock_flags(lVar4 + 0x148,0,0);
  }
  pcVar5 = *(code **)(*(long *)(lVar4 + 0xa08) + 0xb0);
  if (0x3a5 < ((ulong)((long)&LAB_ffffffff8046f398 + -(long)pcVar5) >> 3 | -(long)pcVar5 << 0x3d)) {
    acl_free(&DAT_ffffffff81cf9640,pcVar5);
  }
  iVar9 = (*pcVar5)(param_1,local_90);
  auVar17 = hook_d2f990();
  if (auVar17._0_4_ != 0) {
    lVar12 = *(long *)(param_1 + 8);
    auVar8._8_8_ = auVar17._8_8_;
    auVar8._0_8_ = lVar12;
    auVar17._8_8_ = auVar17._8_8_;
    auVar17._0_8_ = lVar12;
    if (((*(byte *)(lVar12 + 0x338) & 2) != 0) &&
       (auVar17 = auVar8, (*(byte *)(param_1 + 0xec) & 4) == 0)) {
      auVar17 = hook_23e4c0(local_90[0],local_40,local_80);
    }
  }
  rdtscp();
  *(ulong *)(param_1 + 0x390) = auVar17._8_8_ << 0x20 | auVar17._0_8_;
  *(ulong *)(param_1 + 0x390) =
       *(ulong *)(param_1 + 0x390) |
       (ulong)(uint)(param_4 << (*(char *)(in_GS_OFFSET + 0x878) == '\x01')) << 0x3c;
  iVar10 = hook_d2f940();
  if (iVar10 != 0) {
    hook_2b79b0(lVar4,param_1,local_90);
  }
  lVar12 = *(long *)(lVar4 + 1000);
  if ((lVar12 == 0) ||
     ((uVar6 = *(ulong *)(*(long *)(param_1 + 0x460) + 0xe8), *(ulong *)(lVar12 + 0xf0) <= uVar6 &&
      (uVar6 < *(ulong *)(lVar12 + 0xf8))))) {
LAB_ffffffff805f8665:
    if ((((*(byte *)(param_1 + 0x529) & 2) != 0) && (local_90[0] != 0x1b0)) &&
       ((local_90[0] != 0x259 && (local_90[0] != 0x27a)))) {
      printf("mDBG: Invalid syscall on debughandler (%d)\n");
      mdbg_eccfe0(param_1,0xa002030a);
      iVar9 = 0x4e;
      goto joined_r0xffffffff805f86e7;
    }
  }
  else {
    if ((local_90[0] == 0x1a1) &&
       (((lVar7 = *(long *)(lVar4 + 0xa08), lVar7 != 0 && (*(int **)(lVar7 + 0x40) != (int *)0x0))
        && (lVar13 = (long)**(int **)(lVar7 + 0x40), 0 < lVar13)))) {
      if ((*(byte *)(lVar7 + 0xf0) & 1) == 0) {
        if (*(long *)(lVar4 + 0x200) == 0) goto LAB_ffffffff805f8658;
        uVar15 = *(long *)(lVar7 + 0xd0) + *(long *)(*(long *)(lVar4 + 0x200) + 0x218);
      }
      else {
        uVar15 = *(ulong *)(lVar7 + 0xe0);
      }
      if ((uVar15 <= uVar6) && (uVar6 < uVar15 + lVar13)) goto LAB_ffffffff805f8665;
    }
LAB_ffffffff805f8658:
    if (*(int *)(lVar12 + 0x150) != 0) goto LAB_ffffffff805f8665;
    uVar11 = proc_sdkver_d4f3c0(lVar4);
    if ((0x14fffff < uVar11) || (local_90[0] != 0x154)) {
      iVar9 = regget_d0f0a0(0x78026400,local_100);
      if ((iVar9 == 0) && (local_100[0] != 0)) {
        _DAT_ffffffff83733bc8 = 0x65;
        snprintf(&DAT_ffffffff83733bf5,0x400,
                 "Kernel: The application directly issues a syscall instruction (%d)",local_90[0]);
        FUN_ffffffff80787890(0,&DAT_ffffffff83733bc8,0xc30,4);
      }
      iVar9 = chk_812030();
      if (iVar9 != 0) {
        printf("PPRBUG-22859: the process pid=%d directly issued a syscall %d at 0x%lx\n",
               *(undefined4 *)(lVar4 + 0xbc),local_90[0],
               *(undefined8 *)(*(long *)(param_1 + 0x460) + 0xe8));
      }
      mdbg_eccfe0(param_1,0xa002030a);
      iVar9 = -2;
      goto joined_r0xffffffff805f86e7;
    }
  }
  if (iVar9 != 0) goto joined_r0xffffffff805f86e7;
  if ((*(byte *)(lVar4 + 0x378) & 4) == 0) {
    if ((*(byte *)(lVar4 + 0xb1) & 8) == 0) goto LAB_ffffffff805f8693;
LAB_ffffffff805f8808:
    mtx_lock_flags(lVar4 + 0x148,0,0,0);
    *(int *)(param_1 + 0x3d0) = local_90[0];
    *(undefined4 *)(param_1 + 0x3d4) = local_40;
    if ((*(byte *)(lVar4 + 0x37a) & 1) != 0) {
      ptracestop(param_1,5);
    }
    mtx_unlock_flags(lVar4 + 0x148,0,0,0);
    bVar3 = *(byte *)(param_1 + 0x2c0);
  }
  else {
    mtx_lock_flags(lVar4 + 0x148,0,0,0);
    stopevent(lVar4,4,local_40);
    mtx_unlock_flags(lVar4 + 0x148,0,0,0);
    if ((*(byte *)(lVar4 + 0xb1) & 8) != 0) goto LAB_ffffffff805f8808;
LAB_ffffffff805f8693:
    bVar3 = *(byte *)(param_1 + 0x2c0);
  }
  if ((bVar3 & 4) != 0) {
    pcVar5 = *(code **)(*(long *)(lVar4 + 0xa08) + 0xb0);
    if (0x3a5 < ((ulong)((long)&LAB_ffffffff8046f398 + -(long)pcVar5) >> 3 | -(long)pcVar5 << 0x3d))
    {
      acl_free(&DAT_ffffffff81cf9660,pcVar5);
    }
    iVar9 = (*pcVar5)(param_1,local_90);
    mtx_lock_flags(lVar4 + 0x148,0,0,0);
    *(int *)(param_1 + 0x3d0) = local_90[0];
    *(undefined4 *)(param_1 + 0x3d4) = local_40;
    mtx_unlock_flags(lVar4 + 0x148,0,0,0);
    iVar10 = hook_d2f990();
    if (((iVar10 != 0) && ((*(byte *)(*(long *)(param_1 + 8) + 0x338) & 2) != 0)) &&
       ((*(byte *)(param_1 + 0xec) & 4) == 0)) {
      hook_23e4c0(local_90[0],local_40,local_80);
    }
    if (iVar9 != 0) goto joined_r0xffffffff805f86e7;
  }
  iVar9 = syscall_thread_enter(param_1,local_88);
  pcVar5 = DAT_ffffffff83de5fc0;
  if (iVar9 == 0) {
    if (DAT_ffffffff83de5fc0 != (code *)0x0) {
      if (DAT_ffffffff83de5fc0 != (code *)&LAB_ffffffff804786d0) {
        acl_free(&DAT_ffffffff81cf9680,DAT_ffffffff83de5fc0);
      }
      (*pcVar5)(local_90,0,0);
    }
    if (DAT_ffffffff837118d4 != 0) {
      audit_syscall_enter((undefined2)local_90[0],param_1);
    }
    lVar12 = *(long *)(param_1 + 0x4f0);
    if (lVar12 == 0) {
      lVar12 = *(long *)(*(long *)(param_1 + 8) + 0xc88);
    }
    *(long *)(param_1 + 0x4f8) = lVar12;
    pcVar5 = *(code **)(local_88 + 8);
    if (0x3a5 < ((ulong)((long)&LAB_ffffffff8046f398 + -(long)pcVar5) >> 3 | -(long)pcVar5 << 0x3d))
    {
      acl_free(&DAT_ffffffff81cf96a0,pcVar5);
    }
    iVar9 = (*pcVar5)(param_1,local_80);
    uVar11 = *(uint *)(param_1 + 0xec);
    if ((uVar11 & 0x1000000) != 0) {
      FUN_ffffffff805dd1f0(iVar9,param_1);
      uVar11 = *(uint *)(param_1 + 0xec);
    }
    if ((uVar11 & 0x8000000) == 0) {
      *(int *)(param_1 + 0x4d0) = iVar9;
    }
    pcVar5 = DAT_ffffffff83de5fc0;
    if (DAT_ffffffff83de5fc0 != (code *)0x0) {
      if (DAT_ffffffff83de5fc0 != (code *)&LAB_ffffffff804786d0) {
        acl_free(&DAT_ffffffff81cf96c0,DAT_ffffffff83de5fc0);
      }
      uVar14 = 0xffffffffffffffff;
      if (iVar9 == 0) {
        uVar14 = *(undefined8 *)(param_1 + 0x408);
      }
      (*pcVar5)(local_90,1,uVar14);
    }
    FUN_ffffffff80b0c8a0(param_1,local_88);
  }
joined_r0xffffffff805f86e7:
  if (uVar16 != 0) {
    mtx_lock_flags(lVar4 + 0x148,0,0,0);
    *(byte *)(param_1 + 0x2c0) = *(byte *)(param_1 + 0x2c0) & 0xf7;
    mtx_unlock_flags(lVar4 + 0x148,0,0,0);
  }
  pcVar5 = *(code **)(*(long *)(lVar4 + 0xa08) + 0xa8);
  if (0x10b < ((ulong)((long)&LAB_ffffffff804747b8 + -(long)pcVar5) >> 3 | -(long)pcVar5 << 0x3d)) {
    acl_free(&DAT_ffffffff81cf96e0,pcVar5);
  }
  (*pcVar5)(param_1,iVar9);
  *(undefined8 *)(param_1 + 0x390) = 0;
  if (param_2 != 0) {
    puVar2 = (ulong *)(*(long *)(param_1 + 0x460) + 0xf8);
    *puVar2 = *puVar2 & 0xfffffffffffffeff;
    bzero(local_100,0x70);
    local_a0 = local_a0 | 1;
    local_f0 = 5;
    local_e8 = 2;
    local_d8 = *(undefined8 *)(*(long *)(param_1 + 0x460) + 0xe8);
    FUN_ffffffff80768dc0(param_1,local_100);
  }
  FUN_ffffffff805f8bf0(param_1,iVar9,local_90);
  if (*(ulong *)(*(long *)(param_1 + 0x460) + 0xe8) >> 0x2f != 0) {
    puVar1 = (uint *)(*(long *)(param_1 + 0x3f8) + 0x100);
    *puVar1 = *puVar1 | 1;
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  return;
}

