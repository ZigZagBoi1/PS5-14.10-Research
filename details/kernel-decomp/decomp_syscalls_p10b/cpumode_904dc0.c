// cpumode_904dc0 @ ffffffff80904dc0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* source: sys/freebsd/sys/kern/orbis_cpumode.c */

int cpumode_904dc0(int param_1)

{
  long *plVar1;
  code *pcVar2;
  bool bVar3;
  bool bVar4;
  int iVar5;
  ulong uVar6;
  undefined8 uVar7;
  ulong uVar8;
  uint uVar9;
  ulong uVar10;
  undefined8 *in_GS_OFFSET;
  bool bVar11;
  undefined8 local_48;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  plVar1 = (long *)*in_GS_OFFSET;
  if ((DAT_ffffffff8243bb68 != 0) && (param_1 == 1)) {
    FUN_ffffffff80cb56a0("cpumode:TICK",0);
    FUN_ffffffff80cb56a0("cpumode:TICK",0xf);
    FUN_ffffffff80cb56a0("cpumode:TICK",0);
  }
  if ((DAT_ffffffff8243bb24 == 1) && (DAT_ffffffff8243bb30 == 0)) {
    if (DAT_ffffffff8243bb20 != 1) {
      iVar5 = -1;
      if (param_1 == 1) {
        FUN_ffffffff80ad4290();
      }
      goto LAB_ffffffff8090565e;
    }
    if (DAT_ffffffff83b5c178 == '\x01') {
      if (param_1 == 1) {
        iVar5 = 0;
        thread_lock_flags_(plVar1,0,"W:/Build/J04018345/sys/freebsd/sys/kern/orbis_cpumode.c",0x471)
        ;
        if (DAT_ffffffff83b5c240 != 0) {
          taskqueue_enqueue(DAT_ffffffff83b5c238,&DAT_ffffffff8243bc10);
        }
        spinlock_exit(*plVar1 + 0x18,0,0,0);
        FUN_ffffffff80ad4290();
      }
      else {
        iVar5 = -(uint)(*(int *)((long)in_GS_OFFSET + 0x34) != 3);
      }
      goto LAB_ffffffff8090565e;
    }
  }
  uVar8 = 0;
  spinlock_enter(&DAT_ffffffff83b5c198,0,0,0);
  thread_lock_flags_(plVar1,0,"W:/Build/J04018345/sys/freebsd/sys/kern/orbis_cpumode.c");
  if (param_1 == 2) {
    if (((DAT_ffffffff83b5c230 != '\x01') || (DAT_ffffffff8243bb28 == 0)) ||
       (*(int *)((long)in_GS_OFFSET + 0x34) != 3)) {
      spinlock_exit(*plVar1 + 0x18,0,0,0);
      spinlock_exit(&DAT_ffffffff83b5c198,0,0,0);
      iVar5 = -1;
      goto LAB_ffffffff8090565e;
    }
    bVar11 = false;
LAB_ffffffff80905102:
    uVar8 = 0;
    bVar4 = false;
  }
  else {
    bVar11 = param_1 == 1;
    if (!bVar11) goto LAB_ffffffff80905102;
    bVar4 = false;
    if (DAT_ffffffff8243bb30 != 0) {
      if (DAT_ffffffff8243bb34 == 1) {
        printf("[cpumode]Warning CMC period overlapped to next periord");
        DAT_ffffffff8243bb34 = 0;
        FUN_ffffffff808c41d0(0);
        spinlock_enter(&DAT_ffffffff83b5c1b8,0,0,0);
        FUN_ffffffff80cef3a0(&DAT_ffffffff83b5c1e8);
        DAT_ffffffff8243bb50 = 0;
        bzero(&DAT_ffffffff8243bb58,0x10);
        spinlock_exit(&DAT_ffffffff83b5c1b8,0,0,0);
        if (DAT_ffffffff8243bb68 != 0) {
          cmdbg_hook_cmc_modechanged(DAT_ffffffff8243bb34,1);
        }
      }
      spinlock_enter(&DAT_ffffffff83b5c1b8,0,0,0);
      DAT_ffffffff8243bb50 = 1;
      spinlock_exit(&DAT_ffffffff83b5c1b8,0,0,0);
      if (DAT_ffffffff8243bb68 != 0) {
        cmdbg_hook_cmc_modechanged(1,0);
      }
      iVar5 = FUN_ffffffff808c41d0(1);
      DAT_ffffffff8243bb34 = 1;
      if (iVar5 == 0) {
        local_48 = 0;
        local_40 = 0x116ebd4cfd0842;
        spinlock_enter(&DAT_ffffffff83b5c1b8,0,0,0);
        binuptime(&DAT_ffffffff8243bb58);
        DAT_ffffffff8243bb58 =
             DAT_ffffffff8243bb58 + (ulong)(0xffee9142b302f7bd < DAT_ffffffff8243bb60);
        DAT_ffffffff8243bb60 = DAT_ffffffff8243bb60 + 0x116ebd4cfd0842;
        FUN_ffffffff80cef3a0(&DAT_ffffffff83b5c1e8);
        _DAT_ffffffff83b5c228 = 1;
        _DAT_ffffffff83b5c218 = &LAB_ffffffff8046f9a8;
        FUN_ffffffff80cef1e0(&DAT_ffffffff83b5c1e8,&local_48);
        if (DAT_ffffffff8243bb68 != 0) {
          FUN_ffffffff80904ce0();
        }
        spinlock_exit(&DAT_ffffffff83b5c1b8,0,0,0);
      }
      if ((DAT_ffffffff8243bb24 == 1) && (DAT_ffffffff8243bb20 != 1)) {
        if (*(int *)((long)in_GS_OFFSET + 0x34) == 0) {
          FUN_ffffffff808c3030(plVar1);
        }
        else {
          FUN_ffffffff808c2f40(0);
        }
        spinlock_exit(*plVar1 + 0x18,0,0,0);
        spinlock_exit(&DAT_ffffffff83b5c198,0,0,0);
        FUN_ffffffff80ad4290();
        iVar5 = -1;
        goto LAB_ffffffff8090565e;
      }
      bVar4 = true;
      bVar11 = true;
      uVar8 = 1;
      DAT_ffffffff83b5c234 = 1;
    }
  }
  if ((DAT_ffffffff8243bb24 == 0) || (DAT_ffffffff8243bb20 == 1)) {
    if (DAT_ffffffff8243bb28 == 0) {
      if (param_1 == 0) {
        DAT_ffffffff8243bb28 = 1;
        FUN_ffffffff80cef3a0(&DAT_ffffffff83b5c280);
        if (DAT_ffffffff8243bb24 == 1) {
          local_40 = (long)DAT_ffffffff8243bb48 * 0x10c6f7a0b5ed;
        }
        else {
          local_40 = 0x22ee41919ac671;
        }
        local_48 = 0;
        _DAT_ffffffff83b5c2c0 = 1;
        _DAT_ffffffff83b5c2b0 = &LAB_ffffffff8046f9a0;
        FUN_ffffffff80cef1e0(&DAT_ffffffff83b5c280,&local_48);
        iVar5 = FUN_ffffffff80d2f940();
        pcVar2 = DAT_ffffffff83e36968;
        if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
          if (8 < ((ulong)((long)&LAB_ffffffff804753f0 + -(long)DAT_ffffffff83e36968) >> 3 |
                  -(long)DAT_ffffffff83e36968 << 0x3d)) {
            acl_free(&DAT_ffffffff8243bb70,DAT_ffffffff83e36968);
          }
          (*pcVar2)(1);
        }
      }
      else {
        FUN_ffffffff80cef3a0(&DAT_ffffffff83b5c280);
        if (DAT_ffffffff8243bb24 == 1) {
          local_40 = (long)DAT_ffffffff8243bb4c * 0x10c6f7a0b5ed;
        }
        else {
          local_40 = 0x13a92a305531bc0;
        }
        local_48 = 0;
        _DAT_ffffffff83b5c2c0 = 1;
        _DAT_ffffffff83b5c2b0 = &LAB_ffffffff8046f9a0;
        FUN_ffffffff80cef1e0(&DAT_ffffffff83b5c280,&local_48);
        DAT_ffffffff83b5c234 = 1;
        bVar4 = true;
      }
      goto LAB_ffffffff8090550a;
    }
    if (DAT_ffffffff83b5c230 != '\0') {
      DAT_ffffffff8243bb28 = 0;
      FUN_ffffffff80cef3a0(&DAT_ffffffff83b5c280);
      if (DAT_ffffffff8243bb24 == 1) {
        local_40 = (long)DAT_ffffffff8243bb4c * 0x10c6f7a0b5ed;
      }
      else {
        local_40 = 0x13a92a305531bc0;
      }
      local_48 = 0;
      _DAT_ffffffff83b5c2c0 = 1;
      _DAT_ffffffff83b5c2b0 = &LAB_ffffffff8046f9a0;
      FUN_ffffffff80cef1e0(&DAT_ffffffff83b5c280,&local_48);
      iVar5 = FUN_ffffffff80d2f940();
      pcVar2 = DAT_ffffffff83e36968;
      if (param_1 == 2) {
        if (DAT_ffffffff82ef1010 != 0 && iVar5 != 0) {
          if (8 < ((ulong)((long)&LAB_ffffffff804753f0 + -(long)DAT_ffffffff83e36968) >> 3 |
                  -(long)DAT_ffffffff83e36968 << 0x3d)) {
            acl_free(&DAT_ffffffff8243bbb0,DAT_ffffffff83e36968);
          }
          uVar7 = 3;
LAB_ffffffff80905399:
          (*pcVar2)(uVar7);
        }
      }
      else if (DAT_ffffffff82ef1010 != 0 && iVar5 != 0) {
        if (8 < ((ulong)((long)&LAB_ffffffff804753f0 + -(long)DAT_ffffffff83e36968) >> 3 |
                -(long)DAT_ffffffff83e36968 << 0x3d)) {
          acl_free(&DAT_ffffffff8243bbd0,DAT_ffffffff83e36968);
        }
        uVar7 = 0;
        goto LAB_ffffffff80905399;
      }
      DAT_ffffffff83b5c230 = '\0';
      bVar4 = true;
      if (bVar11 != false) {
        DAT_ffffffff83b5c234 = 1;
      }
      goto LAB_ffffffff8090550a;
    }
    FUN_ffffffff80cef3a0(&DAT_ffffffff83b5c280);
    iVar5 = FUN_ffffffff80d2f940();
    pcVar2 = DAT_ffffffff83e36968;
    if (((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) && ((DAT_ffffffff83b5c1c0 & 1) != 0)) {
      if (8 < ((ulong)((long)&LAB_ffffffff804753f0 + -(long)DAT_ffffffff83e36968) >> 3 |
              -(long)DAT_ffffffff83e36968 << 0x3d)) {
        acl_free(&DAT_ffffffff8243bb90,DAT_ffffffff83e36968);
      }
      (*pcVar2)(2);
    }
    _DAT_ffffffff83b5c2c0 = 1;
    local_48 = 0;
    _DAT_ffffffff83b5c2b0 = &LAB_ffffffff8046f9a0;
    local_40 = 0x68db8bac71094;
    FUN_ffffffff80cef1e0(&DAT_ffffffff83b5c280,&local_48);
    DAT_ffffffff83b5c230 = '\x01';
    bVar3 = false;
    DAT_ffffffff83b5c234 = bVar11;
    spinlock_exit(*plVar1 + 0x18,0,0,0);
    uVar6 = 0;
  }
  else {
LAB_ffffffff8090550a:
    spinlock_exit(*plVar1 + 0x18,0,0,0);
    bVar3 = true;
    uVar6 = (ulong)(DAT_ffffffff8243bb20 == 1) << 3;
    if (DAT_ffffffff8243bb24 == 0) {
      uVar6 = uVar6 | 1L << ((ulong)(byte)(&DAT_ffffffff815f1750)[(long)DAT_ffffffff8243bb2c * 8] &
                            0x3f) |
                      1L << ((ulong)(byte)(&DAT_ffffffff815f1754)[(long)DAT_ffffffff8243bb2c * 8] &
                            0x3f);
    }
  }
  uVar10 = 0;
  do {
    if (((uVar6 | uVar8) >> (uVar10 & 0x3f) & 1) != 0) {
      if ((int)uVar10 == *(int *)((long)in_GS_OFFSET + 0x34)) {
        plVar1 = (long *)*in_GS_OFFSET;
        thread_lock_flags_(plVar1,0,"W:/Build/J04018345/sys/freebsd/sys/kern/orbis_cpumode.c",0x2b4)
        ;
        FUN_ffffffff808c3030(plVar1);
        spinlock_exit(*plVar1 + 0x18,0,0,0);
      }
      else {
        FUN_ffffffff808c2f40(uVar10);
      }
    }
    uVar9 = (int)uVar10 + 1;
    uVar10 = (ulong)uVar9;
  } while (uVar9 <= DAT_ffffffff83f4ed18);
  iVar5 = 0;
  spinlock_exit(&DAT_ffffffff83b5c198,0,0,0);
  if (((!bVar3) && (DAT_ffffffff8243bb20 == 1)) && (DAT_ffffffff83b5c240 != 0)) {
    taskqueue_enqueue(DAT_ffffffff83b5c238,&DAT_ffffffff8243bc10);
  }
  if ((bVar4) && ((DAT_ffffffff83b5c234 & 1) != 0)) {
    if (param_1 == 0) {
      taskqueue_enqueue(DAT_ffffffff83b5c238,&DAT_ffffffff8243bbf0);
    }
    else {
      FUN_ffffffff80ad4290();
    }
    DAT_ffffffff83b5c234 = 0;
  }
LAB_ffffffff8090565e:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar5;
}

