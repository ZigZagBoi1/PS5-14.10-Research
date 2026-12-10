// ipmi_c7dee0 @ ffffffff80c7dee0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmi_c7dee0(ulong param_1,long param_2,int param_3)

{
  int *piVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined8 uVar7;
  undefined4 uVar8;
  undefined8 *puVar9;
  long *plVar10;
  long lVar11;
  ulong uVar12;
  undefined8 uVar13;
  long *plVar14;
  long lVar15;
  uint uVar16;
  uint uVar17;
  ulong uVar18;
  long *in_GS_OFFSET;
  undefined8 local_470;
  long local_460;
  undefined1 local_458;
  undefined7 uStack_457;
  undefined8 local_450;
  undefined8 local_448;
  undefined8 local_440;
  long alStack_438 [64];
  undefined4 auStack_238 [64];
  undefined4 auStack_138 [64];
  long local_38;
  
  uVar18 = param_1 & 0xffffffff;
  local_38 = __stack_chk_guard;
  local_458 = 0;
  iVar4 = ipmi_acquire_kid(param_1,0x8001,&local_460,*(undefined4 *)(param_2 + 0xbc));
  lVar11 = 0x10000;
  if (iVar4 != 0) {
    lVar15 = 0;
    local_470 = 0xa0020320;
    iVar5 = iVar4;
    goto LAB_ffffffff80c7e5d4;
  }
  FUN_ffffffff80b67ac0(&local_458,*(undefined8 *)(local_460 + 0x18),0x20);
  if (param_3 == 0) {
LAB_ffffffff80c7e047:
    iVar5 = ipmi_destroy_kid(uVar18,0x8001,param_2,param_3);
    if (iVar5 == 0) {
      LOCK();
      *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
      UNLOCK();
      uVar18 = 0;
      sx_xlock(DAT_ffffffff8277e218,0,0,0);
      sx_xlock(local_460 + 0x28,0,0,0);
      *(undefined1 *)(local_460 + 0x7c) = 4;
      if ((*(byte *)(local_460 + 0x7e) & 0x10) != 0) {
        lVar11 = *(long *)(local_460 + 0x50);
        if (lVar11 == 0) {
          if (**(long **)(local_460 + 0x58) != local_460 + 0x28) goto LAB_ffffffff80c7e9da;
          *(long **)(DAT_ffffffff8277e218 + 0x28) = *(long **)(local_460 + 0x58);
        }
        else {
          if (*(long *)(lVar11 + 0x30) != local_460 + 0x50) {
            FUN_ffffffff80a01050();
            FUN_ffffffff80a01880
                      (0xffffffff80c7ea20,local_460 + 0x28,*(long *)(local_460 + 0x50),
                       *(undefined8 *)(*(long *)(local_460 + 0x50) + 0x30),local_460 + 0x50);
            uVar13 = 4;
            lVar11 = *(long *)(local_460 + 0x50);
            plVar10 = (long *)(local_460 + 0x28);
            plVar14 = (long *)(local_460 + 0x50);
            uVar7 = *(undefined8 *)(lVar11 + 0x30);
LAB_ffffffff80c7e9a9:
            FUN_ffffffff80ec8050
                      (uVar13,
                       "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                       ,plVar10,lVar11,uVar7,plVar14);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
          if (**(long **)(local_460 + 0x58) != local_460 + 0x28) {
LAB_ffffffff80c7e9da:
            FUN_ffffffff80a01050();
            FUN_ffffffff80a017c0
                      (0xffffffff80c7e9da,local_460 + 0x28,*(undefined8 **)(local_460 + 0x58),
                       **(undefined8 **)(local_460 + 0x58));
            uVar13 = 8;
            puVar9 = *(undefined8 **)(local_460 + 0x58);
            plVar10 = (long *)(local_460 + 0x28);
            uVar7 = *puVar9;
LAB_ffffffff80c7e92b:
            FUN_ffffffff80ec8050
                      (uVar13,
                       "Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                       plVar10,puVar9,uVar7);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
          *(long **)(lVar11 + 0x30) = *(long **)(local_460 + 0x58);
        }
        **(undefined8 **)(local_460 + 0x58) = *(undefined8 *)(local_460 + 0x50);
        *(uint *)(local_460 + 0x7c) = *(uint *)(local_460 + 0x7c) & 0xffefffff;
        *(int *)(DAT_ffffffff8277e218 + 0x30) = *(int *)(DAT_ffffffff8277e218 + 0x30) + -1;
      }
      if (*(long **)(DAT_ffffffff8277e218 + 0x38) != (long *)0x0) {
        uVar12 = 0;
        plVar10 = *(long **)(DAT_ffffffff8277e218 + 0x38);
        do {
          plVar14 = (long *)*plVar10;
          uVar18 = uVar12;
          if ((((int)plVar10[9] == (int)param_1) && (*(int *)((long)plVar10 + 0x4c) != -1)) &&
             ((*(uint *)((long)plVar10 + 0x14) & 0x500) == 0)) {
            *(uint *)((long)plVar10 + 0x14) = *(uint *)((long)plVar10 + 0x14) & 0xfffffafe;
            if (plVar14 == (long *)0x0) {
              if (*(long **)plVar10[1] != plVar10) {
LAB_ffffffff80c7e8f7:
                FUN_ffffffff80a01050();
                FUN_ffffffff80a017c0
                          (0xffffffff80c7e8f7,plVar10,(undefined8 *)plVar10[1],
                           *(undefined8 *)plVar10[1]);
                puVar9 = (undefined8 *)plVar10[1];
                uVar13 = 0x10;
LAB_ffffffff80c7e925:
                uVar7 = *puVar9;
                goto LAB_ffffffff80c7e92b;
              }
              *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)plVar10[1];
            }
            else {
              if ((long *)plVar14[1] != plVar10) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01880
                          (0xffffffff80c7e96f,plVar10,*plVar10,*(undefined8 *)(*plVar10 + 8),plVar10
                          );
                lVar11 = *plVar10;
                uVar13 = 0xc;
LAB_ffffffff80c7e99f:
                uVar7 = *(undefined8 *)(lVar11 + 8);
                plVar14 = plVar10;
                goto LAB_ffffffff80c7e9a9;
              }
              if (*(long **)plVar10[1] != plVar10) goto LAB_ffffffff80c7e8f7;
              plVar14[1] = (long)plVar10[1];
            }
            *(long *)plVar10[1] = *plVar10;
            *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
            uVar18 = (ulong)((int)uVar12 + 1);
            alStack_438[uVar12] = (long)plVar10;
            FUN_ffffffff80e329f0();
          }
          uVar12 = uVar18;
          plVar10 = plVar14;
        } while (plVar14 != (long *)0x0);
      }
      uVar17 = (uint)uVar18;
      uVar16 = 0;
      lVar11 = *(long *)(local_460 + 0x60);
      if (lVar11 != 0) {
        do {
          lVar15 = *(long *)(lVar11 + 0x28);
          sx_xlock(lVar11,0,0,0);
          lVar2 = *(long *)(lVar11 + 0x198);
          if (((lVar2 != 0) ||
              ((*(long *)(lVar11 + 0x460) != 0 && (*(int *)(*(long *)(lVar11 + 0x460) + 4) == 0))))
             && ((*(int *)(lVar2 + 4) == 0 ||
                 ((*(long *)(lVar11 + 0x460) != 0 && (*(int *)(*(long *)(lVar11 + 0x460) + 4) == 0))
                 )))) {
            auStack_238[uVar16] = *(undefined4 *)(lVar2 + 0x10);
            auStack_138[uVar16] = *(undefined4 *)(lVar11 + 0x1a8);
            FUN_ffffffff8074b520(local_460);
            if (*(long *)(lVar11 + 0x198) == 0) {
              if (*(long *)(lVar11 + 0x460) == 0) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01710(0xffffffff80c7e8c6,&local_458,*(undefined4 *)(lVar11 + 0x20));
                uVar8 = *(undefined4 *)(lVar11 + 0x20);
                uVar7 = 0x28;
LAB_ffffffff80c7e963:
                FUN_ffffffff80ec8050
                          (uVar7,"destroyServer(%s), unexpected connection status(0x%08x)",
                           &local_458,uVar8);
                    /* WARNING: Does not return */
                pcVar3 = (code *)invalidInstructionException();
                (*pcVar3)();
              }
              if ((*(uint *)(lVar11 + 0x20) & 0xffff0004) != 0x20020004) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01710(0xffffffff80c7e892,&local_458,*(undefined4 *)(lVar11 + 0x20));
                uVar8 = *(undefined4 *)(lVar11 + 0x20);
                uVar7 = 0x24;
                goto LAB_ffffffff80c7e963;
              }
              *(int *)(local_460 + 0x74) = *(int *)(local_460 + 0x74) + -1;
            }
            else if (*(long *)(lVar11 + 0x460) == 0) {
              if ((*(uint *)(lVar11 + 0x20) & 0x20000) != 0) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01710(0xffffffff80c7e934,&local_458,*(undefined4 *)(lVar11 + 0x20));
                uVar8 = *(undefined4 *)(lVar11 + 0x20);
                uVar7 = 0x18;
                goto LAB_ffffffff80c7e963;
              }
              *(int *)(local_460 + 0x70) = *(int *)(local_460 + 0x70) + -1;
              uVar17 = *(uint *)(lVar11 + 0x20);
              if ((~uVar17 & 0x10000040) == 0) {
                FUN_ffffffff80e329f0(lVar11);
                uVar17 = *(uint *)(lVar11 + 0x20);
              }
              if (((~uVar17 & 0x2010000) == 0) || ((uVar17 & 0x10010000) == 0x10010000)) {
                if (*(long **)(DAT_ffffffff8277e218 + 0x38) != (long *)0x0) {
                  plVar10 = *(long **)(DAT_ffffffff8277e218 + 0x38);
                  do {
                    plVar14 = (long *)*plVar10;
                    if (((int)plVar10[3] == *(int *)(*(long *)(lVar11 + 0x198) + 8)) &&
                       (*(int *)((long)plVar10 + 0x1c) == *(int *)(*(long *)(lVar11 + 0x198) + 0x20)
                       )) {
                      *(byte *)((long)plVar10 + 0x14) = *(byte *)((long)plVar10 + 0x14) & 0xfe;
                      if (plVar14 == (long *)0x0) {
                        if (*(long **)plVar10[1] != plVar10) {
LAB_ffffffff80c7ea70:
                          FUN_ffffffff80a01050();
                          FUN_ffffffff80a017c0
                                    (0xffffffff80c7ea70,plVar10,(undefined8 *)plVar10[1],
                                     *(undefined8 *)plVar10[1]);
                          puVar9 = (undefined8 *)plVar10[1];
                          uVar13 = 0x20;
                          goto LAB_ffffffff80c7e925;
                        }
                        *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)plVar10[1];
                      }
                      else {
                        if ((long *)plVar14[1] != plVar10) {
                          FUN_ffffffff80a01050();
                          FUN_ffffffff80a01880
                                    (0xffffffff80c7eaa3,plVar10,*plVar10,
                                     *(undefined8 *)(*plVar10 + 8),plVar10);
                          lVar11 = *plVar10;
                          uVar13 = 0x1c;
                          goto LAB_ffffffff80c7e99f;
                        }
                        if (*(long **)plVar10[1] != plVar10) goto LAB_ffffffff80c7ea70;
                        plVar14[1] = (long)plVar10[1];
                      }
                      *(long *)plVar10[1] = *plVar10;
                      *(int *)(DAT_ffffffff8277e218 + 0x34) =
                           *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
                      alStack_438[uVar18] = (long)plVar10;
                      FUN_ffffffff80e329f0();
                      uVar17 = *(uint *)(lVar11 + 0x20);
                      uVar18 = (ulong)((int)uVar18 + 1);
                      break;
                    }
                    plVar10 = plVar14;
                  } while (plVar14 != (long *)0x0);
                }
              }
              *(uint *)(lVar11 + 0x20) = uVar17 & 0xffffff | 0x1000000;
              FUN_ffffffff8074bda0(lVar11);
            }
            else {
              if ((*(uint *)(lVar11 + 0x20) & 0x20000) == 0) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01710(0xffffffff80c7e85e,&local_458,*(undefined4 *)(lVar11 + 0x20));
                uVar8 = *(undefined4 *)(lVar11 + 0x20);
                uVar7 = 0x14;
                goto LAB_ffffffff80c7e963;
              }
              *(int *)(local_460 + 0x70) = *(int *)(local_460 + 0x70) + -1;
              *(int *)(local_460 + 0x74) = *(int *)(local_460 + 0x74) + -1;
              *(undefined1 *)(lVar11 + 0x23) = 0x10;
              FUN_ffffffff809ce860(lVar11,0,1);
            }
            uVar16 = uVar16 + 1;
            if ((*(byte *)(lVar11 + 0x20) & 8) != 0) {
              FUN_ffffffff80e329f0(lVar11);
            }
          }
          uVar17 = (uint)uVar18;
          sx_xunlock(lVar11,0,0);
          lVar11 = lVar15;
        } while (lVar15 != 0);
      }
      *(undefined8 *)(local_460 + 0x90) = 0;
      *(undefined8 *)(local_460 + 0x98) = 0;
      sx_xunlock(local_460 + 0x28,0,0);
      sx_xunlock(DAT_ffffffff8277e218,0,0);
      LOCK();
      piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar5 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
      if (iVar5 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
      }
      if (uVar16 != 0) {
        uVar18 = 0;
        do {
          FUN_ffffffff805a9ed0(auStack_138[uVar18],auStack_238[uVar18]);
          uVar18 = uVar18 + 1;
        } while (uVar16 != uVar18);
      }
      ipmi_release_kid(param_1 & 0xffffffff,0x8001,0);
      if (uVar17 != 0) {
        uVar18 = 0;
        do {
          lVar11 = alStack_438[uVar18];
          lVar15 = *(long *)(lVar11 + 0x70);
          if (lVar15 != 0) {
            uVar7 = chanbuf_7cc0(lVar15);
            chanbuf_free_7b90(lVar15,uVar7);
            FUN_ffffffff805a7920(*(undefined8 *)(lVar11 + 0x70));
            uma_zfree(DAT_ffffffff8277e230,*(undefined8 *)(lVar11 + 0x70),0);
            *(undefined8 *)(lVar11 + 0x70) = 0;
          }
          uma_zfree(DAT_ffffffff8277e228,lVar11,0);
          uVar18 = uVar18 + 1;
        } while (uVar17 != uVar18);
      }
      iVar5 = 0;
      lVar15 = 0;
      local_470 = 0;
      lVar11 = 0x10000;
      goto LAB_ffffffff80c7e5d4;
    }
    lVar15 = 0;
    ipmi_release_kid(uVar18,0x8001,0);
    lVar11 = 0x10002;
  }
  else {
    FUN_ffffffff80e2b5f0(*in_GS_OFFSET,0x1702,uVar18,0xffffffff,0xffffffff,0,0,0,&local_458);
    iVar5 = FUN_ffffffff80d2f940();
    pcVar3 = DAT_ffffffff83e369a0;
    if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff827aced0,DAT_ffffffff83e369a0);
      }
      (*pcVar3)(8,2,0x1702,CONCAT71(uStack_457,local_458),local_450,local_448,local_440,
                param_1 & 0xffffffff | 0xffffffff0000,0,0);
    }
    lVar15 = (long)*(int *)(local_460 + 0x74);
    if (lVar15 < 1) goto LAB_ffffffff80c7e047;
    iVar5 = 0x10;
    lVar11 = 0x10001;
  }
  local_470 = 0;
  ipmi_release_kid(uVar18,0x8001,0);
LAB_ffffffff80c7e5d4:
  param_1 = param_1 & 0xffffffff;
  if (param_3 == 0) {
    if (iVar5 != 2) {
      iVar4 = iVar5 + -0x7ffe0000;
      if (iVar5 == 0) {
        iVar4 = 0;
      }
      FUN_ffffffff80e2b800
                (param_2,0x1711,param_1,0xffffffff,0xffffffff,iVar4,*(undefined4 *)(param_2 + 0x36c)
                 ,0,&local_458);
      iVar6 = FUN_ffffffff80d2f940();
      pcVar3 = DAT_ffffffff83e369a0;
      if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
        if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                -(long)DAT_ffffffff83e369a0 << 0x3d)) {
          FUN_ffffffff80658740(&DAT_ffffffff827acf10,DAT_ffffffff83e369a0);
        }
        (*pcVar3)(8,2,0x1711,CONCAT71(uStack_457,local_458),local_450,local_448,local_440,
                  param_1 | 0xffffffff0000,CONCAT44(*(undefined4 *)(param_2 + 0x36c),iVar4),0);
      }
    }
  }
  else {
    uVar17 = iVar5 + 0x80020000;
    if (iVar5 == 0) {
      uVar17 = 0;
    }
    FUN_ffffffff80e2b5f0
              (*in_GS_OFFSET,0x1703,param_1,0xffffffff,0xffffffff,uVar17,lVar11,lVar15,&local_458);
    iVar6 = FUN_ffffffff80d2f940();
    pcVar3 = DAT_ffffffff83e369a0;
    if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff827acef0,DAT_ffffffff83e369a0);
      }
      (*pcVar3)(8,2,0x1703,CONCAT71(uStack_457,local_458),local_450,local_448,local_440,
                param_1 | 0xffffffff0000,(ulong)uVar17 | lVar11 << 0x20,lVar15);
    }
    if ((iVar4 != 0) && (lVar2 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar2 + 8) + 0x5d4))
       ) {
      printf("[IPMIMGR](%d): ",0xc2);
      printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
             *(undefined4 *)(lVar2 + 0x9c),lVar2 + 0x294,local_470,lVar11,lVar15);
      FUN_ffffffff80eccfe0(lVar2,local_470);
    }
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return iVar5;
}

