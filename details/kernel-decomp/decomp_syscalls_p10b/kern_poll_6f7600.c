// kern_poll_6f7600 @ ffffffff806f7600  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/sys_generic.c */

int kern_poll_6f7600(long *param_1,long param_2,uint param_3,ulong *param_4,long param_5)

{
  long *plVar1;
  ulong uVar2;
  long *plVar3;
  long lVar4;
  long *plVar5;
  long *plVar6;
  int *piVar7;
  undefined8 *puVar8;
  code *pcVar9;
  ushort uVar10;
  short sVar11;
  int iVar12;
  uint *__ptr;
  undefined8 *puVar13;
  long lVar14;
  ushort uVar15;
  undefined8 uVar16;
  long lVar17;
  short *psVar18;
  long lVar19;
  uint *puVar20;
  uint uVar21;
  ulong uVar22;
  ulong uVar23;
  int iVar24;
  uint uVar25;
  long *plVar26;
  undefined8 *in_GS_OFFSET;
  long local_138;
  uint local_12c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (param_4 == (ulong *)0x0) {
    lVar19 = -1;
    uVar16 = 0;
  }
  else {
    uVar23 = *param_4;
    iVar12 = 0x16;
    if (((long)uVar23 < 0) || (uVar2 = param_4[1], 999999999 < uVar2)) goto LAB_ffffffff806f7e20;
    if (uVar2 == 0 && uVar23 == 0) {
      uVar16 = 0;
      lVar19 = 0;
    }
    else {
      uVar22 = 0x3fffffff;
      if (uVar23 < 0x3fffffff) {
        uVar22 = uVar23;
      }
      binuptime(&local_138);
      lVar19 = (uVar2 * 0x44b82fa09 >> 0x20 | uVar22 << 0x20) +
               (local_138 << 0x20 | (ulong)local_12c);
      uVar16 = 0x68d58;
      if (*(char *)(param_1[1] + 0xc81) != '\x01') {
        lVar19 = ((ulong)(lVar19 != (lVar19 / 0x418937) * 0x418937) + lVar19 / 0x418937) * 0x418937;
        uVar16 = 0x1f734;
      }
    }
  }
  if ((0x400 < param_3) && (iVar12 = 0x16, DAT_ffffffff83b60428 < param_3))
  goto LAB_ffffffff806f7e20;
  if (param_3 < 0x21) {
    __ptr = (uint *)&local_138;
  }
  else {
    __ptr = malloc((ulong)param_3 << 3);
  }
  copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
  iVar12 = copyin_460eb0(param_2,__ptr,(ulong)param_3 << 3);
  if (iVar12 == 0) {
    if (param_5 == 0) {
LAB_ffffffff806f786d:
      puVar13 = (undefined8 *)param_1[0xd];
      if (puVar13 == (undefined8 *)0x0) {
        puVar13 = malloc(0x58);
        param_1[0xd] = (long)puVar13;
        _mtx_init(puVar13 + 7,"sellck",0,0);
        cv_init(puVar13 + 8,"select");
      }
      *(undefined4 *)(puVar13 + 10) = 0;
      *puVar13 = 0;
      puVar13[1] = puVar13;
      do {
        plVar3 = *(long **)(param_1[1] + 0x48);
        plVar1 = plVar3 + 8;
        sx_slock(plVar1,0,0,0);
        if (param_3 == 0) {
          sx_sunlock(plVar1,0,0);
          param_1[0x81] = 0;
        }
        else {
          iVar24 = 0;
          puVar20 = __ptr;
          uVar25 = param_3;
          do {
            uVar21 = *puVar20;
            if ((int)plVar3[5] < (int)uVar21) {
LAB_ffffffff806f7960:
              *(undefined2 *)((long)puVar20 + 6) = 0x20;
              iVar24 = iVar24 + 1;
            }
            else if ((int)uVar21 < 0) {
              *(undefined2 *)((long)puVar20 + 6) = 0;
            }
            else {
              lVar17 = *(long *)(*plVar3 + 8 + (ulong)uVar21 * 0x30);
              if (lVar17 == 0) goto LAB_ffffffff806f7960;
              lVar4 = param_1[0xd];
              lVar14 = *(long *)(lVar4 + 0x10);
              if (lVar14 == 0) {
                lVar14 = uma_zalloc(DAT_ffffffff837839a8,0,0x102);
                *(long *)(lVar4 + 0x10) = lVar14;
              }
              *(long *)(lVar14 + 0x28) = lVar4;
              *(uint **)(*(long *)(lVar4 + 0x10) + 0x30) = puVar20;
              lVar14 = *(long *)(lVar4 + 0x18);
              if (lVar14 == 0) {
                lVar14 = uma_zalloc(DAT_ffffffff837839a8,0,0x102);
                *(long *)(lVar4 + 0x18) = lVar14;
              }
              *(long *)(lVar14 + 0x28) = lVar4;
              *(uint **)(*(long *)(lVar4 + 0x18) + 0x30) = puVar20;
              uVar21 = puVar20[1];
              lVar4 = param_1[0x28];
              pcVar9 = *(code **)(*(long *)(lVar17 + 8) + 0x20);
              if (0xf < ((ulong)((long)&LAB_ffffffff804739b8 + -(long)pcVar9) >> 3 |
                        -(long)pcVar9 << 0x3d)) {
                acl_free(&DAT_ffffffff81d0d0a0,pcVar9);
              }
              uVar10 = (*pcVar9)(lVar17,(int)(short)uVar21,lVar4,param_1);
              uVar15 = uVar10 & 0xfffb;
              if ((uVar10 & 0x10) == 0) {
                uVar15 = uVar10;
              }
              *(ushort *)((long)puVar20 + 6) = uVar15;
              iVar24 = (iVar24 + 1) - (uint)(uVar15 == 0);
            }
            puVar20 = puVar20 + 2;
            uVar25 = uVar25 - 1;
          } while (uVar25 != 0);
          iVar12 = 0;
          sx_sunlock(plVar1,0,0);
          param_1[0x81] = (long)iVar24;
          if (iVar24 != 0) break;
        }
        lVar4 = param_1[0xd];
        lVar17 = lVar4 + 0x38;
        mtx_lock_flags(lVar17,0,0,0);
        uVar25 = *(uint *)(lVar4 + 0x50);
        *(uint *)(lVar4 + 0x50) = uVar25 | 2;
        if ((uVar25 & 1) == 0) {
          if (lVar19 == -1) {
            iVar12 = maybe__cv_wait_sig(lVar4 + 0x40,lVar4 + 0x20,0x20);
          }
          else {
            if (lVar19 == 0) {
              mtx_unlock_flags(lVar17,0,0,0);
              iVar12 = 0x23;
              break;
            }
            iVar12 = _cv_timedwait_sig_sbt(lVar4 + 0x40,lVar4 + 0x20,lVar19,uVar16,0x220);
          }
          mtx_unlock_flags(lVar17,0,0,0);
          if (iVar12 != 0) break;
        }
        else {
          mtx_unlock_flags(lVar17,0,0,0);
        }
        plVar3 = (long *)param_1[0xd];
        plVar5 = *(long **)(param_1[1] + 0x48);
        plVar1 = plVar5 + 8;
        sx_slock(plVar1,0,0,0);
        lVar17 = 0;
        if ((long *)*plVar3 != (long *)0x0) {
          iVar12 = 0;
          plVar26 = (long *)*plVar3;
          do {
            plVar6 = (long *)*plVar26;
            piVar7 = (int *)plVar26[6];
            lVar17 = plVar26[3];
            FUN_ffffffff806f82c0(plVar3);
            if (lVar17 == 0) {
              lVar17 = *(long *)(*plVar5 + 8 + (long)*piVar7 * 0x30);
              if (lVar17 == 0) {
                *(undefined2 *)((long)piVar7 + 6) = 0x20;
                iVar12 = iVar12 + 1;
              }
              else {
                iVar24 = piVar7[1];
                pcVar9 = *(code **)(*(long *)(lVar17 + 8) + 0x20);
                lVar4 = param_1[0x28];
                if (0xf < ((ulong)((long)&LAB_ffffffff804739b8 + -(long)pcVar9) >> 3 |
                          -(long)pcVar9 << 0x3d)) {
                  acl_free(&DAT_ffffffff81d0d0a0,pcVar9);
                }
                sVar11 = (*pcVar9)(lVar17,(int)(short)iVar24,lVar4,param_1);
                *(short *)((long)piVar7 + 6) = sVar11;
                iVar12 = (iVar12 + 1) - (uint)(sVar11 == 0);
              }
            }
            plVar26 = plVar6;
          } while (plVar6 != (long *)0x0);
          lVar17 = (long)iVar12;
        }
        iVar12 = 0;
        sx_sunlock(plVar1,0,0);
        *(undefined4 *)(plVar3 + 10) = 0;
        param_1[0x81] = lVar17;
      } while (lVar17 == 0);
      puVar13 = (undefined8 *)param_1[0xd];
      puVar8 = (undefined8 *)*puVar13;
      while (puVar8 != (undefined8 *)0x0) {
        puVar8 = (undefined8 *)*puVar8;
        FUN_ffffffff806f82c0(puVar13);
      }
      *(undefined4 *)(puVar13 + 10) = 0;
      goto LAB_ffffffff806f7d18;
    }
    iVar12 = FUN_ffffffff807668f0(param_1,3,param_5,(long)param_1 + 0x254,0);
    if (iVar12 == 0) {
      *(byte *)((long)param_1 + 0xec) = *(byte *)((long)param_1 + 0xec) | 1;
      thread_lock_flags_(param_1,0,"W:/Build/J04018345/sys/freebsd/sys/kern/sys_generic.c",0x5a9);
      *(byte *)((long)param_1 + 0xe5) = *(byte *)((long)param_1 + 0xe5) | 8;
      spinlock_exit(*param_1 + 0x18,0,0,0);
      goto LAB_ffffffff806f786d;
    }
    if (iVar12 != 0x23) goto LAB_ffffffff806f7d25;
LAB_ffffffff806f7d5a:
    uVar23 = 0;
    if (param_3 != 0) {
      param_2 = param_2 + 6;
      psVar18 = (short *)((long)__ptr + 6);
      uVar25 = param_3;
      do {
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar12 = copyout(psVar18,param_2,2);
        if (iVar12 != 0) goto LAB_ffffffff806f7e0e;
        uVar21 = ((int)uVar23 + 1) - (uint)(*psVar18 == 0);
        uVar23 = (ulong)uVar21;
        param_2 = param_2 + 8;
        psVar18 = psVar18 + 4;
        uVar25 = uVar25 - 1;
      } while (uVar25 != 0);
      uVar23 = (ulong)uVar21;
    }
    iVar12 = 0;
    param_1[0x81] = uVar23;
  }
  else {
LAB_ffffffff806f7d18:
    if (iVar12 == 0x23) goto LAB_ffffffff806f7d5a;
LAB_ffffffff806f7d25:
    if (iVar12 == 0) goto LAB_ffffffff806f7d5a;
    if ((iVar12 == -1) && (iVar12 = -2, (*(byte *)(param_1[1] + 0x562) & 2) == 0)) {
      iVar12 = 4;
    }
  }
LAB_ffffffff806f7e0e:
  if (0x20 < param_3) {
    free(__ptr);
  }
LAB_ffffffff806f7e20:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar9 = (code *)invalidInstructionException();
    (*pcVar9)();
  }
  return iVar12;
}

