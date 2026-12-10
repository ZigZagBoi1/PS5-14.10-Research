// ipmicmd_809cfeb0 @ ffffffff809cfeb0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_809cfeb0(undefined8 param_1,int param_2,uint *param_3,undefined4 *param_4)

{
  int *piVar1;
  long lVar2;
  long *plVar3;
  code *pcVar4;
  bool bVar5;
  uint uVar6;
  int iVar7;
  ulong uVar8;
  long *plVar9;
  char *pcVar10;
  long lVar11;
  undefined8 uVar12;
  uint uVar13;
  undefined4 uVar14;
  long *in_GS_OFFSET;
  long local_88;
  long local_80;
  ulong local_78;
  undefined8 local_70;
  int local_64;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_64 = 0;
  local_58 = 0;
  local_70 = ipmi_acquire_kid(param_2,0x8004,&local_60,0x3ffffff);
  if ((int)local_70 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    LOCK();
    *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
    UNLOCK();
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar11 = *(long *)(local_60 + 0x28);
    if (*(long *)(lVar11 + 0x460) == 0) {
      uVar14 = 0xffffffff;
    }
    else {
      uVar14 = *(undefined4 *)(*(long *)(lVar11 + 0x460) + 8);
    }
    uVar6 = *(uint *)(lVar11 + 0x20);
    uVar13 = *(uint *)(lVar11 + 0x38);
    if ((uVar6 & 0xffff0004) == 0x4020004) {
      uVar6 = *param_3;
      if (uVar6 < *(uint *)(lVar11 + 400)) {
        lVar2 = *(long *)(lVar11 + 0x1c8 + (ulong)uVar6 * 0x20);
        *(undefined8 *)(lVar11 + 0x1c8 + (ulong)uVar6 * 0x20) = *(undefined8 *)(param_3 + 2);
        lVar11 = *(long *)(local_60 + 0x28);
        iVar7 = *(int *)(lVar11 + 0x1d0 + (ulong)*param_3 * 0x20);
        plVar9 = *(long **)(lVar11 + 0x1b8 + (ulong)*param_3 * 0x20);
        local_64 = iVar7;
        if (plVar9 != (long *)0x0) {
          do {
            if ((*(uint *)(plVar9 + 2) & 1) == 0) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a017c0(0xffffffff809d035c,(long)param_2,&local_58,(long)(int)plVar9[2]);
              uVar14 = (undefined4)plVar9[2];
              pcVar10 = "syscallCancelEventFlag(0x%08x:%s), pCurWaiterCB->flags=0x%08x";
              uVar12 = 0x2c;
              goto LAB_ffffffff809d0392;
            }
            plVar3 = (long *)*plVar9;
            *(uint *)(plVar9 + 2) = *(uint *)(plVar9 + 2) & 0xfffffff6 | 8;
            plVar9[5] = lVar2;
            if (plVar3 == (long *)0x0) {
              if (*(long **)plVar9[1] != plVar9) goto LAB_ffffffff809d03a0;
              *(undefined8 **)(*(long *)(local_60 + 0x28) + 0x1c0 + (ulong)*param_3 * 0x20) =
                   (undefined8 *)plVar9[1];
            }
            else {
              if ((long *)plVar3[1] != plVar9) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01880
                          (0xffffffff809d03da,plVar9,*plVar9,*(undefined8 *)(*plVar9 + 8),plVar9);
                FUN_ffffffff80ec8050
                          (0x30,
                           "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                           ,plVar9,*plVar9,*(undefined8 *)(*plVar9 + 8),plVar9);
                    /* WARNING: Does not return */
                pcVar4 = (code *)invalidInstructionException();
                (*pcVar4)();
              }
              if (*(long **)plVar9[1] != plVar9) {
LAB_ffffffff809d03a0:
                FUN_ffffffff80a01050();
                FUN_ffffffff80a017c0
                          (0xffffffff809d03a0,plVar9,(undefined8 *)plVar9[1],
                           *(undefined8 *)plVar9[1]);
                FUN_ffffffff80ec8050
                          (0x34,
                           "Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                           plVar9,(undefined8 *)plVar9[1],*(undefined8 *)plVar9[1]);
                    /* WARNING: Does not return */
                pcVar4 = (code *)invalidInstructionException();
                (*pcVar4)();
              }
              plVar3[1] = (long)plVar9[1];
            }
            *(long *)plVar9[1] = *plVar9;
            piVar1 = (int *)(*(long *)(local_60 + 0x28) + 0x1d0 + (ulong)*param_3 * 0x20);
            *piVar1 = *piVar1 + -1;
            FUN_ffffffff80e329f0(plVar9);
            plVar9 = plVar3;
          } while (plVar3 != (long *)0x0);
          lVar11 = *(long *)(local_60 + 0x28);
          iVar7 = *(int *)(lVar11 + 0x1d0 + (ulong)*param_3 * 0x20);
        }
        if (iVar7 != 0) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0
                    (0xffffffff809d0435,(long)param_2,&local_58,
                     *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x1d0 + (ulong)*param_3 * 0x20));
          pcVar10 = "syscallCancelEventFlag(0x%08x:%s), numWaiter=%d";
          uVar12 = 0x38;
          uVar14 = *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x1d0 + (ulong)*param_3 * 0x20);
LAB_ffffffff809d0392:
          FUN_ffffffff80ec8050(uVar12,pcVar10,param_2,&local_58,uVar14);
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        bVar5 = true;
        local_88 = 0;
        local_70 = 0;
        local_80 = 0x4920000;
        uVar6 = 0;
      }
      else {
        local_70 = 0x16;
        bVar5 = false;
        local_80 = 0x4920002;
        local_88 = 0xa002031f;
      }
    }
    else {
      local_70 = 3;
      local_88 = 0;
      bVar5 = false;
      local_80 = 0x4920001;
    }
    local_78 = (ulong)uVar6;
    FUN_ffffffff80e798b0(lVar11,0,0);
    LOCK();
    piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar7 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar7 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    FUN_ffffffff80817330(param_2,0x8004,0);
    if (bVar5) {
      lVar11 = *(long *)(param_3 + 4);
      if (lVar11 != 0) {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        local_70 = copyout(&local_64,lVar11,4);
        if ((int)local_70 != 0) {
          local_78 = *(ulong *)(param_3 + 4);
          uVar8 = (ulong)uVar13;
          local_80 = 0x4920003;
          local_88 = 0xa002031f;
          goto LAB_ffffffff809d01f0;
        }
      }
      *param_4 = 0;
      local_70 = 0;
      goto LAB_ffffffff809d02d3;
    }
    uVar8 = (ulong)uVar13;
  }
  else {
    local_80 = 0x4920000;
    uVar14 = 0xffffffff;
    local_78 = 0;
    uVar8 = 0xffffffff;
    local_88 = 0xa002031f;
  }
LAB_ffffffff809d01f0:
  uVar13 = (int)local_70 + 0x80020000;
  FUN_ffffffff80e2b5f0(*in_GS_OFFSET,0x2719,uVar8,param_2,uVar14,uVar13,local_80,local_78,&local_58)
  ;
  iVar7 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff827648a0,DAT_ffffffff83e369a0);
    }
    (*pcVar4)(8,2,0x2719,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              uVar8 & 0xffff | CONCAT44(uVar14,param_2 << 0x10) & 0xffffffffffff,
              (ulong)uVar13 | local_80 << 0x20,local_78);
  }
LAB_ffffffff809d02d3:
  if ((local_88 != 0) &&
     (lVar11 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar11 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar11 + 0x9c),lVar11 + 0x294,local_88,local_80,local_78);
    FUN_ffffffff80eccfe0(lVar11,local_88);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return local_70;
}

