// osem_wait_e41620 @ ffffffff80e41620  (PS5 kernel 14.22, Ghidra decompilation)


int osem_wait_e41620(long param_1,int param_2,uint *param_3)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  code *pcVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  undefined8 *puVar9;
  long lVar10;
  undefined8 uVar11;
  long *plVar12;
  long *in_GS_OFFSET;
  long local_a0;
  long local_98;
  long local_90;
  long local_88;
  long local_80;
  long local_78;
  long local_70;
  long local_68;
  long local_60;
  long *local_58;
  long local_50;
  int local_48;
  undefined8 local_44;
  long local_38;
  
  lVar1 = param_1 + 0x18;
  local_38 = __stack_chk_guard;
  mtx_lock_flags(lVar1,0,0,0);
  if ((*(uint *)(param_1 + 0x44) & 0x1000) != 0) {
    mtx_unlock_flags(lVar1,0,0,0);
    iVar5 = 0xd;
    goto LAB_ffffffff80e416b6;
  }
  if (param_2 <= *(int *)(param_1 + 0x40)) {
    *(int *)(param_1 + 0x40) = *(int *)(param_1 + 0x40) - param_2;
    iVar5 = 0;
    mtx_unlock_flags(lVar1,0,0,0);
    goto LAB_ffffffff80e416b6;
  }
  if (*(int *)(param_1 + 0x4c) < param_2) {
    mtx_unlock_flags(lVar1,0,0,0);
    iVar5 = 0x16;
    goto LAB_ffffffff80e416b6;
  }
  lVar2 = *in_GS_OFFSET;
  local_44 = 0;
  local_50 = lVar2;
  local_48 = param_2;
  if ((*(uint *)(param_1 + 0x44) & 1) == 0) {
    plVar12 = (long *)(param_1 + 0x30);
    do {
      plVar12 = (long *)*plVar12;
      if (plVar12 == (long *)0x0) goto LAB_ffffffff80e41744;
    } while (*(ushort *)(plVar12[2] + 0x3c2) <= *(ushort *)(lVar2 + 0x3c2));
    plVar3 = (long *)plVar12[1];
    if ((long *)*plVar3 != plVar12) {
      maybe___rw_wunlock_hard();
      FUN_ffffffff80a017c0
                (0xffffffff80e41a12,plVar12,(undefined8 *)plVar12[1],*(undefined8 *)plVar12[1]);
      puVar9 = (undefined8 *)plVar12[1];
      uVar11 = 3;
      goto LAB_ffffffff80e41a6b;
    }
    *(long **)plVar12[1] = &local_60;
    plVar12[1] = (long)&local_60;
    local_60 = (long)plVar12;
    local_58 = plVar3;
  }
  else {
LAB_ffffffff80e41744:
    local_60 = 0;
    local_58 = *(long **)(param_1 + 0x38);
    *local_58 = (long)&local_60;
    *(long **)(param_1 + 0x38) = &local_60;
  }
  *(int *)(param_1 + 0x50) = *(int *)(param_1 + 0x50) + 1;
  if (param_3 == (uint *)0x0) {
    do {
      iVar7 = maybe__cv_wait_sig(param_1 + 0x20,param_1,0);
    } while (iVar7 == 0 && local_44._4_4_ == 0);
  }
  else {
    FUN_ffffffff80dda2e0(&local_70,*param_3);
    while( true ) {
      local_98 = local_68 / 1000;
      local_a0 = local_70;
      FUN_ffffffff808c8770(lVar2,&local_80);
      lVar10 = DAT_ffffffff83b603d0;
      iVar5 = tvtohz(&local_a0);
      iVar5 = _cv_timedwait_sig_sbt(param_1 + 0x20,param_1,iVar5 * lVar10,0,0x100);
      FUN_ffffffff808c8770(lVar2,&local_90);
      local_90 = local_90 - local_80;
      local_88 = local_88 - local_78;
      if ((iVar5 != 0x23 && iVar5 != 0) || (local_44._4_4_ != 0)) break;
      if (local_88 < 0) {
        local_90 = local_90 + -1;
        local_88 = local_88 + 1000000000;
      }
      lVar10 = local_70 - local_90;
      if (lVar10 == 0) {
        if (local_68 <= local_88) goto LAB_ffffffff80e41909;
      }
      else if (local_70 < local_90) {
LAB_ffffffff80e41909:
        iVar7 = 0x23;
        goto LAB_ffffffff80e4190f;
      }
      local_68 = local_68 - local_88;
      local_70 = lVar10;
      if (local_68 < 0) {
        local_70 = lVar10 + -1;
        local_68 = local_68 + 1000000000;
      }
    }
    if (local_88 < 0) {
      local_90 = local_90 + -1;
      local_88 = local_88 + 1000000000;
    }
    iVar7 = 4;
    if (iVar5 != -1) {
      iVar7 = iVar5;
    }
LAB_ffffffff80e4190f:
    uVar6 = FUN_ffffffff80dda310(&local_90);
    uVar8 = *param_3 - uVar6;
    if (*param_3 < uVar6) {
      uVar8 = 0;
    }
    *param_3 = uVar8;
  }
  iVar5 = 0;
  if ((iVar7 != 0) && (local_44._4_4_ == 0)) {
    plVar3 = *(long **)(param_1 + 0x30);
    do {
      plVar12 = plVar3;
      if (plVar12 == (long *)0x0) goto LAB_ffffffff80e419ad;
      plVar3 = (long *)*plVar12;
    } while (plVar12 != &local_60);
    if (plVar3 == (long *)0x0) {
      if (*(long **)plVar12[1] != &local_60) goto LAB_ffffffff80e41a3f;
      *(undefined8 **)(param_1 + 0x38) = (undefined8 *)plVar12[1];
    }
    else {
      if ((long *)plVar3[1] != &local_60) {
        maybe___rw_wunlock_hard();
        maybe_softdep_flushworklist
                  (0xffffffff80e41a7a,&local_60,*plVar12,*(undefined8 *)(*plVar12 + 8),&local_60);
        maybe_panic(7,
                    "Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                    ,plVar12,*plVar12,*(undefined8 *)(*plVar12 + 8),plVar12);
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      if (*(long **)plVar12[1] != &local_60) {
LAB_ffffffff80e41a3f:
        maybe___rw_wunlock_hard();
        FUN_ffffffff80a017c0
                  (0xffffffff80e41a3f,&local_60,(undefined8 *)plVar12[1],*(undefined8 *)plVar12[1]);
        puVar9 = (undefined8 *)plVar12[1];
        uVar11 = 0xb;
LAB_ffffffff80e41a6b:
        maybe_panic(uVar11,"Bad link in \"list\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                    plVar12,puVar9,*puVar9);
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      plVar3[1] = (long)plVar12[1];
    }
    *(long *)plVar12[1] = *plVar12;
LAB_ffffffff80e419ad:
    iVar5 = iVar7;
    if (iVar7 == 0x23) {
      iVar5 = 0x3c;
      *param_3 = 0;
    }
  }
  iVar7 = *(int *)(param_1 + 0x50) + -1;
  *(int *)(param_1 + 0x50) = iVar7;
  if ((iVar7 == 0 & *(byte *)(param_1 + 0x45) >> 4) == 1) {
    cv_signal(param_1 + 0x20);
  }
  mtx_unlock_flags(lVar1,0,0,0);
  if (iVar5 == 0) {
    iVar5 = (int)local_44;
  }
LAB_ffffffff80e416b6:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar5;
}

