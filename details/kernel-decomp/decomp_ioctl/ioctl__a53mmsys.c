// ioctl__a53mmsys @ ffffffff80a34c70  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | source: sys/mp4/x86/kernel/modules/a53mm/a53mm.c */

ulong ioctl__a53mmsys(undefined8 param_1,long param_2,long *param_3)

{
  long lVar1;
  ulong uVar2;
  code *pcVar3;
  int iVar4;
  uint uVar5;
  undefined4 uVar6;
  ulong uVar7;
  void *__ptr;
  long lVar8;
  undefined8 uVar9;
  ulong uVar10;
  long *in_GS_OFFSET;
  int local_238 [128];
  long local_38;
  
  local_38 = __stack_chk_guard;
  iVar4 = ucred_caps0_bit62(*(undefined8 *)(*in_GS_OFFSET + 0x140));
  if (iVar4 == 0) {
LAB_ffffffff80a34e14:
    uVar7 = 1;
  }
  else {
    uVar7 = 0x16;
    if (param_2 < 0xc018b508) {
      if (param_2 < 0xc010b50b) {
        if (param_2 == 0xc004b50c) {
          uVar7 = FUN_ffffffff809bc920
                            (0x240,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                             0xaa8);
          if ((int)uVar7 == 0) {
            *(int *)param_3 = DAT_ffffffff83cb8638;
            FUN_ffffffff809bcbf0
                      ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0xaac);
LAB_ffffffff80a350b4:
            uVar7 = 0;
          }
        }
        else if (param_2 == 0xc008b509) {
          uVar7 = FUN_ffffffff809bc920
                            (0x40,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                             0xa51);
          if ((int)uVar7 == 0) {
            if (DAT_ffffffff83cb8638 == (int)*param_3) {
              if (*(int *)((long)param_3 + 4) == 0) {
                uVar5 = FUN_ffffffff8090c170(DAT_ffffffff83cb8638,0);
              }
              else {
                uVar5 = FUN_ffffffff8090c030(DAT_ffffffff83cb8638,0);
              }
              uVar7 = (ulong)uVar5;
              uVar9 = 0xa5f;
              goto LAB_ffffffff80a35593;
            }
            uVar9 = 0xa57;
            goto LAB_ffffffff80a35308;
          }
        }
        else if (param_2 == 0xc010b504) {
          if (__stack_chk_guard == local_38) {
            uVar7 = ref_a53mm_unmap_shared_memory(*param_3,param_3[1]);
            return uVar7;
          }
          goto LAB_ffffffff80a35633;
        }
      }
      else if (param_2 == 0xc010b50b) {
        uVar7 = FUN_ffffffff809bc920
                          (0x240,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                           0xa85);
        if ((int)uVar7 == 0) {
          if (DAT_ffffffff83cb8638 == (int)*param_3) {
            iVar4 = FUN_ffffffff8090c030(DAT_ffffffff83cb8638,0);
            if (iVar4 == 0) {
              bzero(local_238,0x200);
              uVar5 = FUN_ffffffff809e4720(local_238);
              uVar7 = (ulong)uVar5;
              uVar6 = FUN_ffffffff8090c170(DAT_ffffffff83cb8638,0);
              FUN_ffffffff809de6e0
                        (uVar6,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2715",
                         "ret == 0");
              FUN_ffffffff809bcbf0
                        ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0xa9c);
              if (uVar5 == 0) {
                uVar7 = FUN_ffffffff80a34be0(local_238,param_3[1],0x200);
              }
              goto LAB_ffffffff80a34e19;
            }
            uVar9 = 0xa91;
          }
          else {
            uVar9 = 0xa8b;
          }
          FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar9);
          uVar7 = 0x16;
        }
      }
      else if (param_2 == 0xc018b506) {
        iVar4 = maybe_nvme_ctrlr_cmd_identify_controller(0xa0);
        uVar7 = 1;
        if ((iVar4 != 0) && (iVar4 = maybe_nvme_ctrlr_cmd_identify_controller(0), iVar4 != 0)) {
          lVar8 = pfind((int)*param_3);
          if (lVar8 == 0) {
            uVar7 = 0x16;
          }
          else {
            *(int *)(lVar8 + 0x358) = *(int *)(lVar8 + 0x358) + 1;
            if ((*(byte *)(lVar8 + 0xb3) & 0x10) == 0) {
              faultin(lVar8);
            }
            lVar1 = lVar8 + 0x148;
            mtx_unlock_flags(lVar1,0,0,0);
            uVar5 = FUN_ffffffff80834790(lVar8,param_3[1],local_238);
            uVar7 = (ulong)uVar5;
            mtx_lock_flags(lVar1,0,0,0);
            iVar4 = *(int *)(lVar8 + 0x358) + -1;
            *(int *)(lVar8 + 0x358) = iVar4;
            if ((iVar4 == 0 & *(byte *)(lVar8 + 0xb1) >> 5) == 1) {
              wakeup(lVar8 + 0x358);
            }
            mtx_unlock_flags(lVar1,0,0,0);
            if (uVar5 == 0) {
              uVar7 = 0;
              *(int *)(param_3 + 2) = local_238[0];
            }
          }
        }
      }
      else if (param_2 == 0xc018b507) {
        if (*param_3 == 0) {
          uVar7 = FUN_ffffffff809bc920
                            (0x40,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                             0x9ee);
          if ((int)uVar7 == 0) {
            __ptr = (void *)0x0;
            goto LAB_ffffffff80a3528a;
          }
        }
        else {
          __ptr = malloc(0x3ffe8);
          uVar7 = FUN_ffffffff809bc920
                            (0x40,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                             0x9ee);
          if ((int)uVar7 == 0) {
LAB_ffffffff80a3528a:
            uVar7 = FUN_ffffffff8090c030(DAT_ffffffff83cb8638,0);
            if ((int)uVar7 == 0) {
              lVar8 = FUN_ffffffff80a2e5a0(DAT_ffffffff83cb8638);
              if (lVar8 == 0) {
                FUN_ffffffff809bcbf0
                          ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x9ff);
                uVar7 = 0xd;
                if (__ptr != (void *)0x0) {
                  free(__ptr);
                  uVar7 = 0xd;
                }
              }
              else {
                param_3[2] = 0;
                uVar2 = param_3[1];
                if (*param_3 == 0) {
                  if (uVar2 != 0) goto LAB_ffffffff80a35553;
                  uVar7 = 0;
                  uVar10 = 0;
                  param_3[2] = (ulong)*(uint *)(lVar8 + 0x3128);
                }
                else if (uVar2 == 0) {
LAB_ffffffff80a35553:
                  uVar7 = 0x16;
                  uVar10 = 0;
                }
                else {
                  uVar10 = (ulong)*(uint *)(lVar8 + 0x3128);
                  uVar7 = 0;
                  if (uVar10 == 0) {
                    uVar10 = 0;
                  }
                  else {
                    if (uVar2 < uVar10) {
                      uVar10 = uVar2;
                    }
                    bcopy((void *)(*(long *)(lVar8 + 0x3120) + 0x850000),__ptr,uVar10 * 0x28);
                  }
                }
                uVar6 = FUN_ffffffff8090c170(DAT_ffffffff83cb8638,0);
                FUN_ffffffff809de6e0
                          (uVar6,0,
                           "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2580",
                           "ret2 == 0");
                FUN_ffffffff809bcbf0
                          ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0xa15);
                if (__ptr != (void *)0x0) {
                  uVar5 = FUN_ffffffff80a34be0(__ptr,*param_3,uVar10 * 0x28);
                  uVar7 = (ulong)uVar5;
                  free(__ptr);
                  if (uVar5 == 0) {
                    param_3[2] = uVar10;
                    goto LAB_ffffffff80a350b4;
                  }
                }
              }
            }
            else {
              FUN_ffffffff809bcbf0
                        ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x9f7);
              if (__ptr != (void *)0x0) goto LAB_ffffffff80a352c6;
            }
          }
          else {
            if (__ptr == (void *)0x0) goto LAB_ffffffff80a34e19;
LAB_ffffffff80a352c6:
            free(__ptr);
          }
        }
      }
    }
    else if (param_2 < 0xc020b50a) {
      if (param_2 == 0xc018b508) {
        uVar7 = FUN_ffffffff809bc920
                          (0x40,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                           0xa28);
        if ((int)uVar7 == 0) {
          if (DAT_ffffffff83cb8638 == (int)*param_3) {
            uVar7 = FUN_ffffffff8090c030(DAT_ffffffff83cb8638,0);
            if ((int)uVar7 == 0) {
              lVar8 = FUN_ffffffff80a2e5a0(DAT_ffffffff83cb8638);
              FUN_ffffffff809dc740
                        (lVar8 != 0,
                         "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2617",
                         "sc != NULL");
              uVar7 = is_mapper_va_cdc430(lVar8,param_3[1]);
              if (uVar7 == 0) {
                uVar7 = 0x16;
              }
              else {
                FUN_ffffffff809dc740
                          ((ulong)((uint)*(undefined8 *)(lVar8 + 0x10) & 0xffff0000) * 0x20 <= uVar7
                           ,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2625",
                           "(((uint64_t)sc->appParam.addressInfo.m_gameBudgetPA_2M) << 21) <= pa");
                FUN_ffffffff809dc740
                          (uVar7 <= (*(ulong *)(lVar8 + 0x10) >> 0xb & 0x7ffe00000) +
                                    (ulong)((uint)*(ulong *)(lVar8 + 0x10) & 0xffff0000) * 0x20,
                           "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2628",
                           "pa <= ((((uint64_t)sc->appParam.addressInfo.m_gameBudgetPA_2M) << 21) + (((uint64_t)sc->appParam.addressInfo.m_num2MiBPaPages) << 21))"
                          );
                param_3[2] = uVar7 + (ulong)((uint)*(undefined8 *)(lVar8 + 0x10) & 0xffff0000) *
                                     -0x20;
                uVar7 = 0;
              }
              uVar6 = FUN_ffffffff8090c170(DAT_ffffffff83cb8638,0);
              FUN_ffffffff809de6e0
                        (uVar6,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2632",
                         "ret2 == 0");
              uVar9 = 0xa49;
            }
            else {
              uVar9 = 0xa34;
            }
LAB_ffffffff80a35593:
            FUN_ffffffff809bcbf0
                      ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar9);
          }
          else {
            uVar9 = 0xa2e;
LAB_ffffffff80a35308:
            FUN_ffffffff809bcbf0
                      ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar9);
            uVar7 = 0x23;
          }
        }
      }
      else {
        if (param_2 == 0xc020b501) {
          if ((int)param_3[3] == 0) {
            if (__stack_chk_guard == local_38) {
              uVar7 = ref_a53mm_unlock_region_with_pid
                                ((int)*param_3,param_3[1],param_3[2],
                                 *(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),0);
              return uVar7;
            }
          }
          else if (__stack_chk_guard == local_38) {
            uVar7 = ref_a53mm_lock_region_with_pid();
            return uVar7;
          }
          goto LAB_ffffffff80a35633;
        }
        if (param_2 == 0xc020b506) {
          iVar4 = maybe_nvme_ctrlr_cmd_identify_controller(0xa0);
          if (iVar4 == 0) goto LAB_ffffffff80a34e14;
          iVar4 = maybe_nvme_ctrlr_cmd_identify_controller(0);
          uVar7 = 1;
          if (iVar4 != 0) {
            if ((int)param_3[3] == 0) {
              if (__stack_chk_guard == local_38) {
                uVar7 = FUN_ffffffff80834040((int)*param_3,param_3[1],param_3[2]);
                return uVar7;
              }
            }
            else if (__stack_chk_guard == local_38) {
              uVar7 = FUN_ffffffff80833ae0();
              return uVar7;
            }
            goto LAB_ffffffff80a35633;
          }
        }
      }
    }
    else if (param_2 < 0xc028b505) {
      if (param_2 == 0xc020b50a) {
        uVar2 = param_3[1];
        uVar7 = 0x16;
        if ((uVar2 < 0x19) &&
           (uVar7 = FUN_ffffffff809bc920
                              (0x40,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                               0xa71), (int)uVar7 == 0)) {
          uVar5 = FUN_ffffffff80a19c10((int)*param_3,local_238);
          uVar7 = (ulong)uVar5;
          FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0xa77);
          if (uVar5 == 0) {
            bcopy(local_238,param_3 + 1,uVar2);
            param_3[1] = uVar2;
            goto LAB_ffffffff80a350b4;
          }
        }
      }
      else if (param_2 == 0xc028b502) {
        if (__stack_chk_guard == local_38) {
          uVar7 = ref_a53mm_create_shared_memory
                            (*param_3,(int)param_3[1],param_3[2],param_3[3],(int)param_3[4]);
          return uVar7;
        }
        goto LAB_ffffffff80a35633;
      }
    }
    else {
      if (param_2 == 0xc028b505) {
        if (__stack_chk_guard == local_38) {
          uVar7 = a53mm_input_ring_is_halted
                            ((int)*param_3,*(int *)((long)param_3 + 4),param_3[1],param_3[2],
                             param_3 + 3,param_3 + 4);
          return uVar7;
        }
        goto LAB_ffffffff80a35633;
      }
      if ((param_2 == 0xc070b503) && (*(uint *)(param_3 + 2) < 2)) {
        if (__stack_chk_guard == local_38) {
          uVar7 = FUN_ffffffff80833900((int)*param_3,param_3[1],*(uint *)(param_3 + 2),param_3 + 3);
          return uVar7;
        }
        goto LAB_ffffffff80a35633;
      }
    }
  }
LAB_ffffffff80a34e19:
  if (__stack_chk_guard == local_38) {
    return uVar7;
  }
LAB_ffffffff80a35633:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}

