// ioctl__fsctrl @ ffffffff8093e310  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__fsctrl(undefined8 param_1,long param_2,undefined4 *param_3,undefined8 param_4,
                   long param_5)

{
  undefined8 *puVar1;
  int iVar2;
  undefined8 *puVar3;
  code *pcVar4;
  int iVar5;
  uint uVar6;
  ulong uVar7;
  long lVar8;
  long lVar9;
  int *piVar10;
  int iVar11;
  undefined *puVar12;
  long lVar13;
  undefined8 *in_GS_OFFSET;
  undefined4 uStack_c8;
  int iStack_c4;
  undefined8 uStack_80;
  undefined **ppuStack_50;
  long lStack_48;
  undefined4 uStack_40;
  long lStack_38;
  
  lStack_38 = __stack_chk_guard;
  uVar7 = priv_check(param_5);
  if ((int)uVar7 == 0) {
    iVar5 = FUN_ffffffff80cf4b80();
    uVar7 = 0x19;
    if (0 < iVar5) {
      if (param_2 == 0xc0389f02) {
        lVar8 = pfind(*param_3);
        if (lVar8 != 0) {
          iVar5 = thunk_FUN_ffffffff80811710(*(undefined8 *)(*(long *)(param_5 + 8) + 0x40));
          if ((iVar5 == 0) ||
             (iVar5 = FUN_ffffffff80811f80(*(undefined8 *)(lVar8 + 0x40)), iVar5 != 0)) {
            if (((int)param_3[1] < 0) ||
               (puVar3 = *(undefined8 **)(lVar8 + 0x48), puVar3 == (undefined8 *)0x0)) {
              mtx_unlock_flags(lVar8 + 0x148,0,0,0);
              uVar7 = 9;
            }
            else {
              LOCK();
              *(int *)(puVar3 + 7) = *(int *)(puVar3 + 7) + 1;
              UNLOCK();
              mtx_unlock_flags(lVar8 + 0x148,0,0,0);
              puVar1 = puVar3 + 8;
              sx_slock(puVar1,0,0,0);
              if (*(int *)*puVar3 < (int)param_3[1]) {
                sx_sunlock(puVar1,0,0);
                if (1 < *(int *)(puVar3 + 7)) {
                  uVar7 = 9;
                  LOCK();
                  piVar10 = (int *)(puVar3 + 7);
                  iVar5 = *piVar10;
                  *piVar10 = *piVar10 + -1;
                  UNLOCK();
                  if (iVar5 != 1) goto LAB_ffffffff8093e34d;
                }
                sx_destroy(puVar1);
                uma_zfree(DAT_ffffffff83bc1eb0,puVar3,0);
                uVar7 = 9;
              }
              else {
                lVar8 = *(long *)((int *)*puVar3 + (long)(int)param_3[1] * 0xc + 2);
                if (lVar8 == 0) {
                  sx_sunlock(puVar1,0,0);
                  uVar7 = 9;
                }
                else {
                  LOCK();
                  *(int *)(lVar8 + 0x28) = *(int *)(lVar8 + 0x28) + 1;
                  UNLOCK();
                  sx_sunlock(puVar1,0,0);
                  *(undefined2 *)(param_3 + 4) = *(undefined2 *)(lVar8 + 0x20);
                  param_3[3] = (*(uint *)(lVar8 + 0x24) & 3) - 1;
                  if ((*(short *)(lVar8 + 0x20) == 1) &&
                     (lVar13 = *(long *)(lVar8 + 0x18), lVar13 != 0)) {
                    *(undefined2 *)((long)param_3 + 0x12) = *(undefined2 *)(lVar13 + 0x1d4);
                    *(undefined8 *)(param_3 + 8) = *(undefined8 *)(lVar8 + 0x40);
                    _vn_lock(lVar13,0x200400,
                             "W:/Build/J04018345/sys/freebsd/sys/kern/kern_descrip.c",0x1309);
                    FUN_ffffffff808bcdf0
                              (lVar13,&uStack_c8,*(undefined8 *)(param_5 + 0x140),0,param_5);
                    ppuStack_50 = &PTR_s_vop_unlock_ffffffff81d1d448;
                    uStack_40 = 0;
                    lStack_48 = lVar13;
                    VOP_UNLOCK_APV(*(undefined8 *)(lVar13 + 8),&ppuStack_50);
                    *(undefined8 *)(param_3 + 6) = uStack_80;
                  }
                  else {
                    *(undefined2 *)((long)param_3 + 0x12) = 0;
                    *(undefined8 *)(param_3 + 8) = 0;
                    *(undefined8 *)(param_3 + 6) = 0;
                  }
                  lVar13 = *(long *)(param_3 + 0xc);
                  if ((param_3 + 10 != (undefined4 *)0x0) &&
                     (*(undefined4 **)(lVar8 + 0x58) != (undefined4 *)0x0)) {
                    param_3[10] = **(undefined4 **)(lVar8 + 0x58);
                  }
                  if (lVar13 == 0) {
                    uVar7 = 0;
                  }
                  else {
                    puVar12 = &DAT_ffffffff814e7c14;
                    if (*(long *)(lVar8 + 0x58) != 0) {
                      puVar12 = (undefined *)(*(long *)(lVar8 + 0x58) + 4);
                    }
                    lVar9 = FUN_ffffffff8064dd10(puVar12,0x3ff);
                    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
                    uVar7 = copyout(puVar12,lVar13,lVar9 + 1);
                  }
                  LOCK();
                  piVar10 = (int *)(lVar8 + 0x28);
                  iVar5 = *piVar10;
                  *piVar10 = *piVar10 + -1;
                  UNLOCK();
                  if (iVar5 == 1) {
                    uVar7 = uVar7 & 0xffffffff;
                    _fdrop(lVar8,param_5);
                  }
                }
                if (1 < *(int *)(puVar3 + 7)) {
                  LOCK();
                  piVar10 = (int *)(puVar3 + 7);
                  iVar5 = *piVar10;
                  *piVar10 = *piVar10 + -1;
                  UNLOCK();
                  if (iVar5 != 1) goto LAB_ffffffff8093e34d;
                }
                uVar7 = uVar7 & 0xffffffff;
                sx_destroy(puVar3 + 8);
                uma_zfree(DAT_ffffffff83bc1eb0,puVar3,0);
              }
            }
          }
          else {
            mtx_unlock_flags(lVar8 + 0x148,0,0,0);
            uVar7 = 1;
          }
          goto LAB_ffffffff8093e34d;
        }
      }
      else {
        if (param_2 != 0xc0209f01) goto LAB_ffffffff8093e34d;
        lVar8 = pfind(*param_3);
        if (lVar8 != 0) {
          param_3[4] = 0;
          iVar5 = thunk_FUN_ffffffff80811710(*(undefined8 *)(*(long *)(param_5 + 8) + 0x40));
          if ((iVar5 == 0) ||
             (iVar5 = FUN_ffffffff80811f80(*(undefined8 *)(lVar8 + 0x40)), iVar5 != 0)) {
            puVar3 = *(undefined8 **)(lVar8 + 0x48);
            if (puVar3 != (undefined8 *)0x0) {
              LOCK();
              *(int *)(puVar3 + 7) = *(int *)(puVar3 + 7) + 1;
              UNLOCK();
              mtx_unlock_flags(lVar8 + 0x148,0,0,0);
              puVar1 = puVar3 + 8;
              sx_slock(puVar1,0,0,0);
              piVar10 = (int *)*puVar3;
              uVar6 = 0;
              lVar8 = 0;
              iVar5 = *piVar10;
              if (0 < iVar5) {
                lVar13 = 8;
                iVar11 = 0;
                lVar8 = 0;
                do {
                  if (((*(long *)((long)piVar10 + lVar13) != 0) &&
                      (iVar11 = iVar11 + 1, (int)param_3[2] <= lVar8)) &&
                     (iVar2 = param_3[4], iVar2 < (int)param_3[1])) {
                    uStack_c8 = (undefined4)lVar8;
                    iStack_c4 = (int)*(short *)(*(long *)((long)piVar10 + lVar13) + 0x20);
                    lVar9 = *(long *)(param_3 + 6);
                    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
                    uVar6 = copyout(&uStack_c8,(long)iVar2 * 8 + lVar9,8);
                    if (uVar6 != 0) goto LAB_ffffffff8093e607;
                    param_3[4] = param_3[4] + 1;
                    piVar10 = (int *)*puVar3;
                    iVar5 = *piVar10;
                  }
                  lVar8 = lVar8 + 1;
                  lVar13 = lVar13 + 0x30;
                } while (lVar8 < iVar5);
                uVar6 = 0;
LAB_ffffffff8093e607:
                lVar8 = (long)iVar11;
              }
              *(long *)(param_5 + 0x408) = lVar8;
              uVar7 = (ulong)uVar6;
              sx_sunlock(puVar1,0,0);
              if (1 < *(int *)(puVar3 + 7)) {
                LOCK();
                piVar10 = (int *)(puVar3 + 7);
                iVar5 = *piVar10;
                *piVar10 = *piVar10 + -1;
                UNLOCK();
                if (iVar5 != 1) goto LAB_ffffffff8093e34d;
              }
              sx_destroy(puVar1);
              uma_zfree(DAT_ffffffff83bc1eb0,puVar3,0);
              goto LAB_ffffffff8093e34d;
            }
            uVar7 = 0;
          }
          else {
            uVar7 = 1;
          }
          mtx_unlock_flags(lVar8 + 0x148,0,0,0);
          goto LAB_ffffffff8093e34d;
        }
      }
      uVar7 = 3;
    }
  }
LAB_ffffffff8093e34d:
  if (__stack_chk_guard != lStack_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return uVar7;
}

