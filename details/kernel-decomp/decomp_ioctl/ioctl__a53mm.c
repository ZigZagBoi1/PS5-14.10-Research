// ioctl__a53mm @ ffffffff80a339c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | source: sys/mp4/x86/kernel/modules/a53mm/a53mm.c */

ulong ioctl__a53mm(undefined8 param_1,long param_2,ulong *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  undefined4 uVar3;
  uint uVar4;
  void *__ptr;
  long lVar5;
  long lVar6;
  long lVar7;
  ulong uVar8;
  ulong uVar9;
  ulong uVar10;
  char *pcVar11;
  ulong *puVar12;
  undefined8 uVar13;
  ulong *puVar14;
  ulong uVar15;
  undefined8 *puVar16;
  long *in_GS_OFFSET;
  byte bVar17;
  ulong local_a8;
  undefined2 local_a0;
  undefined6 uStack_9e;
  long local_98;
  undefined8 local_90;
  ulong local_88;
  ulong local_80;
  long local_78;
  ulong local_70;
  ulong local_68;
  ulong local_60;
  long local_38;
  
  bVar17 = 0;
  local_38 = __stack_chk_guard;
  if (0xc030ac01 < param_2) {
    if (param_2 < 0xc038ac06) {
      if (param_2 == 0xc030ac02) {
        uVar8 = FUN_ffffffff80a18db0
                          (*param_3,param_3[1],param_3[2],param_3[3],(uint)param_3[4],param_3[5]);
        return uVar8;
      }
      if (param_2 != 0xc030ac03) goto switchD_ffffffff80a33aaa_caseD_c018ac08;
      FUN_ffffffff804c2c60(param_3);
      puVar16 = &local_90;
      if (param_3[4] == 0) {
        puVar16 = (undefined8 *)0x0;
      }
      local_a8 = ref_a53mm_send_call_indirect_buffer_command
                           ((uint)*param_3,param_3[1],(uint)param_3[2],param_3[3],puVar16,&local_a0,
                            (uint)param_3[5]);
      if (((int)local_a8 == 0) && (param_3[4] != 0)) {
        local_98 = CONCAT44(local_98._4_4_,(uint)local_90._4_2_);
        FUN_ffffffff804c2c70(0);
        iVar2 = FUN_ffffffff80a34be0(&local_98,param_3[4],4);
        if ((iVar2 != 0) &&
           (lVar7 = *in_GS_OFFSET, 0x3ffffff < *(uint *)(*(long *)(lVar7 + 8) + 0x5d8))) {
          FUN_ffffffff80d2c550
                    (0,0,"[AMM] Access to invalid address : Addr=%#lx, Error=%d\n",param_3[4],iVar2)
          ;
          uVar3 = FUN_ffffffff80640ab0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),0,0);
          printf("[A53MM] metadbg_raise_exception_amm3: ret=%d\n",uVar3);
        }
      }
      else {
        FUN_ffffffff804c2c70(local_a8 & 0xffffffff,0xffffffff);
      }
      iVar2 = FUN_ffffffff80d2f940();
      if (iVar2 != 0 && (int)local_a8 == 0) {
        FUN_ffffffff802cad90(*(undefined8 *)(param_5 + 0x390),(uint)*param_3,local_a0);
      }
    }
    else if (param_2 == 0xc038ac06) {
      local_a8 = 0x16;
      if ((*param_3 < 0x39) &&
         (local_a8 = FUN_ffffffff809bc920
                               (0,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                                0x718), (int)local_a8 == 0)) {
        lVar7 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc));
        if (lVar7 == 0) {
          uVar13 = 0x71e;
          goto LAB_ffffffff80a34635;
        }
        local_90 = *param_3;
        local_80 = *(ulong *)(lVar7 + 0x18) >> 7 & 0x1ffffffe00000;
        local_88 = (ulong)((uint)*(ulong *)(lVar7 + 0x18) & 0xfffffff) << 0x15;
        local_70 = *(ulong *)(lVar7 + 0x20) >> 7 & 0x1ffffffe00000;
        local_78 = (ulong)((uint)*(ulong *)(lVar7 + 0x20) & 0xfffffff) << 0x15;
        local_68 = *(ulong *)(lVar7 + 0x30) >> 0x14;
        local_60 = *(ulong *)(lVar7 + 0x10) >> 0x2e & 0x7fff;
        bcopy(&local_90,param_3,local_90);
        uVar13 = 0x72b;
LAB_ffffffff80a341bd:
        FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar13);
        local_a8 = 0;
      }
    }
    else if (param_2 == 0xc038ac14) {
      local_a8 = FUN_ffffffff809bc920
                           (0x220,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                            0x8bc);
      if ((int)local_a8 == 0) {
        lVar7 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc));
        if (lVar7 == 0) {
          uVar13 = 0x8c2;
          goto LAB_ffffffff80a34459;
        }
        uVar8 = *(ulong *)(lVar7 + 0x18);
        FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x8c9);
        uVar9 = *param_3;
        local_a8 = 0x16;
        if (((uVar9 & 0x3fff) == 0) && (uVar10 = param_3[1], (uVar10 & 0x3fff) == 0)) {
          lVar7 = lVar7 + 0xa588;
          uVar15 = uVar8 >> 7 & 0x1ffffffe00000;
          uVar8 = (ulong)((uint)uVar8 & 0xfffffff) << 0x15;
          if ((uint)param_3[6] == 0) {
            if (uVar9 < uVar15 && uVar8 <= uVar9) {
              FUN_ffffffff8079d300(lVar7);
              FUN_ffffffff8079dd90(lVar7,*param_3,&local_90);
              FUN_ffffffff8079d320(lVar7);
              *param_3 = local_90;
              param_3[1] = local_88;
              strlcpy(param_3 + 2,&local_80,0x20);
              local_a8 = 0;
            }
          }
          else if (uVar10 <= uVar15 && (uVar8 <= uVar9 && uVar9 < uVar10)) {
            local_a8 = FUN_ffffffff8079d910(lVar7,uVar9,uVar10,param_3 + 2);
          }
        }
      }
    }
    else {
      if (param_2 != 0xc070ac05) goto switchD_ffffffff80a33aaa_caseD_c018ac08;
      iVar2 = FUN_ffffffff80cf4b80();
      if (iVar2 == 0) goto LAB_ffffffff80a34443;
      local_a8 = FUN_ffffffff80cde1c0
                           (*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),param_3[1],
                            (uint)param_3[2] & 1,&local_90);
      if ((int)local_a8 == 0) {
        puVar12 = &local_90;
        puVar14 = param_3 + 3;
        for (lVar7 = 0xb; lVar7 != 0; lVar7 = lVar7 + -1) {
          *puVar14 = *puVar12;
          puVar12 = puVar12 + (ulong)bVar17 * -2 + 1;
          puVar14 = puVar14 + (ulong)bVar17 * -2 + 1;
        }
      }
    }
    goto LAB_ffffffff80a34b31;
  }
  switch(param_2) {
  case 0xc018ac07:
    iVar2 = FUN_ffffffff80cf4b80();
    if (iVar2 != 0) {
      if (__stack_chk_guard == local_38) {
        uVar8 = FUN_ffffffff80cdd470(*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),param_3);
        return uVar8;
      }
      goto LAB_ffffffff80a34bd4;
    }
    goto LAB_ffffffff80a34443;
  case 0xc018ac08:
  case 0xc018ac0a:
  case 0xc018ac0c:
  case 0xc018ac0d:
  case 0xc018ac11:
  case 0xc018ac13:
  case 0xc018ac14:
    goto switchD_ffffffff80a33aaa_caseD_c018ac08;
  case 0xc018ac09:
    iVar2 = FUN_ffffffff80cf4b80();
    if (iVar2 != 0) {
      if (__stack_chk_guard == local_38) {
        uVar8 = FUN_ffffffff80a19f30
                          (*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),*param_3,param_3[1],
                           (uint)param_3[2] != 0);
        return uVar8;
      }
      goto LAB_ffffffff80a34bd4;
    }
LAB_ffffffff80a34443:
    local_a8 = 1;
    break;
  case 0xc018ac0b:
    iVar2 = FUN_ffffffff80cf4b80();
    if (iVar2 == 0) goto LAB_ffffffff80a34443;
    local_a8 = FUN_ffffffff809bc920
                         (0,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x76e);
    if ((int)local_a8 != 0) break;
    lVar7 = *in_GS_OFFSET;
    local_a8 = FUN_ffffffff8090c030(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),0);
    if ((int)local_a8 == 0) {
      lVar6 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
      if (lVar6 != 0) {
        uVar8 = is_mapper_va_cdc430(lVar6,*param_3);
        param_3[1] = uVar8;
        if (uVar8 == 0) {
          uVar8 = 0;
        }
        else {
          FUN_ffffffff809dc740
                    ((ulong)((uint)*(undefined8 *)(lVar6 + 0x10) & 0xffff0000) * 0x20 <= uVar8,
                     "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:1925",
                     "(((uint64_t)sc->appParam.addressInfo.m_gameBudgetPA_2M) << 21) <= param->pa");
          FUN_ffffffff809dc740
                    (param_3[1] <=
                     (*(ulong *)(lVar6 + 0x10) >> 0xb & 0x7ffe00000) +
                     (ulong)((uint)*(ulong *)(lVar6 + 0x10) & 0xffff0000) * 0x20,
                     "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:1928",
                     "param->pa <= ((((uint64_t)sc->appParam.addressInfo.m_gameBudgetPA_2M) << 21) + (((uint64_t)sc->appParam.addressInfo.m_num2MiBPaPages) << 21))"
                    );
          uVar8 = param_3[1] + (ulong)((uint)*(undefined8 *)(lVar6 + 0x10) & 0xffff0000) * -0x20;
        }
        param_3[2] = uVar8;
        uVar3 = FUN_ffffffff8090c170(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),0);
        FUN_ffffffff809de6e0
                  (uVar3,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:1932",
                   "ret2 == 0");
        uVar13 = 0x78d;
        goto LAB_ffffffff80a341bd;
      }
      uVar3 = FUN_ffffffff8090c170(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),0);
      FUN_ffffffff809de6e0
                (uVar3,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:1915",
                 "ret2 == 0");
      uVar13 = 0x77c;
      goto LAB_ffffffff80a34459;
    }
    uVar13 = 0x774;
LAB_ffffffff80a3488f:
    FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar13);
    break;
  case 0xc018ac0e:
    uVar8 = *param_3;
    uVar9 = param_3[1];
    uVar3 = *(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc);
    if ((uint)param_3[2] == 0) {
      uVar13 = 0;
LAB_ffffffff80a34509:
      uVar8 = ref_a53mm_unlock_region_with_pid(uVar3,uVar8,uVar9,uVar3,uVar13);
      return uVar8;
    }
    goto LAB_ffffffff80a33fea;
  case 0xc018ac0f:
    if (*param_3 == 0) {
      __ptr = (void *)0x0;
      local_a8 = FUN_ffffffff809bc920
                           (0,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",1999);
      if ((int)local_a8 == 0) {
LAB_ffffffff80a3448b:
        lVar7 = *in_GS_OFFSET;
        local_a8 = FUN_ffffffff8090c030(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),0);
        if ((int)local_a8 == 0) {
          lVar6 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
          if (lVar6 == 0) {
            FUN_ffffffff809bcbf0
                      ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x7e0);
            local_a8 = 0xd;
            if (__ptr != (void *)0x0) {
              free(__ptr);
              local_a8 = 0xd;
            }
          }
          else {
            param_3[2] = 0;
            uVar8 = param_3[1];
            if (*param_3 == 0) {
              if (uVar8 != 0) goto LAB_ffffffff80a348a5;
              local_a8 = 0;
              uVar8 = 0;
              param_3[2] = (ulong)*(uint *)(lVar6 + 0x3128);
            }
            else if (uVar8 == 0) {
LAB_ffffffff80a348a5:
              uVar8 = 0;
              local_a8 = 0x16;
            }
            else {
              uVar9 = (ulong)*(uint *)(lVar6 + 0x3128);
              local_a8 = 0;
              if (uVar9 <= uVar8) {
                uVar8 = uVar9;
              }
              if (uVar9 == 0) {
                uVar8 = 0;
              }
              else {
                bcopy((void *)(*(long *)(lVar6 + 0x3120) + 0x850000),__ptr,uVar8 * 0x28);
                if (*(int *)(lVar6 + 0x3144) == 0) {
                  maybe_memmove(*(long *)(lVar6 + 0x3120) + 0x850000 + uVar8 * 0x28,
                                *(long *)(lVar6 + 0x3120) + 0x850000,
                                (ulong)(uint)(*(int *)(lVar6 + 0x3128) - (int)uVar8) * 0x28);
                  *(int *)(lVar6 + 0x3128) = *(int *)(lVar6 + 0x3128) - (int)uVar8;
                }
              }
            }
            uVar3 = FUN_ffffffff8090c170(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),0);
            FUN_ffffffff809de6e0
                      (uVar3,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2044",
                       "ret2 == 0");
            FUN_ffffffff809bcbf0
                      ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x7fd);
            if (__ptr != (void *)0x0) {
              uVar4 = FUN_ffffffff80a34be0(__ptr,*param_3,uVar8 * 0x28);
              local_a8 = (ulong)uVar4;
              free(__ptr);
              if (uVar4 == 0) {
                param_3[2] = uVar8;
                local_a8 = 0;
              }
            }
          }
        }
        else {
          FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x7d8);
          if (__ptr != (void *)0x0) {
            free(__ptr);
          }
        }
      }
    }
    else {
      __ptr = malloc(0x3ffe8);
      local_a8 = FUN_ffffffff809bc920
                           (0,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",1999);
      if ((int)local_a8 == 0) goto LAB_ffffffff80a3448b;
      if (__ptr != (void *)0x0) {
        free(__ptr);
      }
    }
    break;
  case 0xc018ac10:
    local_a8 = 0x16;
    if ((*param_3 < 0x19) &&
       (local_a8 = FUN_ffffffff809bc920
                             (0x40,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",
                              0x815), (int)local_a8 == 0)) {
      uVar4 = FUN_ffffffff80a19c10(*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),param_3);
      uVar8 = (ulong)uVar4;
      uVar13 = 0x81b;
LAB_ffffffff80a34659:
      FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar13);
LAB_ffffffff80a3465e:
      if (__stack_chk_guard == local_38) {
        return uVar8;
      }
      goto LAB_ffffffff80a34bd4;
    }
    break;
  case 0xc018ac12:
    iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0xa0);
    local_a8 = 1;
    if (iVar2 != 0) {
      iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0);
      local_a8 = 1;
      if (iVar2 != 0) {
        lVar7 = *in_GS_OFFSET;
        local_a8 = FUN_ffffffff80cdd010(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
        if ((int)local_a8 == 0) {
          local_a8 = FUN_ffffffff809bc920
                               (0x200,1,
                                "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x853)
          ;
          if ((int)local_a8 == 0) {
            lVar6 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
            if (lVar6 != 0) {
              uVar8 = *(ulong *)(lVar6 + 0x10);
              uVar9 = param_3[1];
              uVar10 = uVar8 >> 0xb & 0x7ffe00000;
              if (uVar10 < uVar9) {
                FUN_ffffffff809bcbf0
                          ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x86d);
                uVar3 = FUN_ffffffff80cdd1c0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
                pcVar11 = "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2159";
              }
              else if (uVar9 < uVar10) {
                if (((ulong)((uint)*(ulong *)(lVar6 + 0x18) & 0xfffffff) << 0x15 <= *param_3) &&
                   (*param_3 < (*(ulong *)(lVar6 + 0x18) >> 7 & 0x1ffffffe00000))) {
                  iVar2 = FUN_ffffffff8073ca70(&DAT_ffffffff83cb8c40,1);
                  if (iVar2 != 0) {
                    FUN_ffffffff809bcbf0
                              ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x887);
                    uVar3 = FUN_ffffffff80cdd1c0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
                    FUN_ffffffff809de6e0
                              (uVar3,0,
                               "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2185",
                               "ret2 == 0");
                    printf("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c(%d) %s: a53mm_page_migration_switch_dev_state_locked failed : %#x\n"
                           ,0x88a,"a53mm_ioctl",iVar2);
                    local_a8 = 0x10;
                    break;
                  }
                  uVar4 = FUN_ffffffff80a19f00
                                    (*param_3,(ulong)((uint)uVar8 & 0xffff0000) * 0x20 + uVar9,
                                     (short)param_3[2],*(undefined1 *)((long)param_3 + 0x12));
                  uVar8 = (ulong)uVar4;
                  uVar3 = FUN_ffffffff8073ca70(&DAT_ffffffff83cb8c40,0);
                  FUN_ffffffff809de6e0
                            (uVar3,0,
                             "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2194",
                             "ret2 == 0");
                  FUN_ffffffff809bcbf0
                            ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x894);
                  uVar3 = FUN_ffffffff80cdd1c0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
                  FUN_ffffffff809de6e0
                            (uVar3,0,
                             "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2199",
                             "ret2 == 0");
                  goto LAB_ffffffff80a3465e;
                }
                FUN_ffffffff809bcbf0
                          ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x87e);
                uVar3 = FUN_ffffffff80cdd1c0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
                pcVar11 = "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2176";
              }
              else {
                FUN_ffffffff809bcbf0
                          ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x876);
                uVar3 = FUN_ffffffff80cdd1c0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
                pcVar11 = "W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2168";
              }
              FUN_ffffffff809de6e0(uVar3,0,pcVar11,"ret2 == 0");
              goto switchD_ffffffff80a33aaa_caseD_c018ac08;
            }
            FUN_ffffffff809bcbf0
                      ("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x85d);
            uVar3 = FUN_ffffffff80cdd1c0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
            FUN_ffffffff809de6e0
                      (uVar3,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2143",
                       "ret2 == 0");
            local_a8 = 0xd;
          }
          else {
            uVar3 = FUN_ffffffff80cdd1c0();
            FUN_ffffffff809de6e0
                      (uVar3,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c:2134",
                       "ret2 == 0");
          }
        }
      }
    }
    break;
  case 0xc018ac15:
    uVar8 = *param_3;
    uVar9 = param_3[1];
    uVar3 = *(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc);
    if ((uint)param_3[2] == 0) {
      uVar13 = 1;
      goto LAB_ffffffff80a34509;
    }
LAB_ffffffff80a33fea:
    uVar8 = ref_a53mm_lock_region_with_pid(uVar3);
    return uVar8;
  default:
    switch(param_2) {
    case 0xc004ac01:
      local_a8 = 0;
      break;
    case 0xc004ac08:
      iVar2 = FUN_ffffffff80cf4b80();
      if (iVar2 == 0) goto LAB_ffffffff80a34443;
      local_a8 = FUN_ffffffff809bc920
                           (0,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x743)
      ;
      if ((int)local_a8 == 0) {
        uVar4 = FUN_ffffffff80a19790((uint)*param_3);
        uVar8 = (ulong)uVar4;
        uVar13 = 0x747;
        goto LAB_ffffffff80a34659;
      }
      break;
    case 0xc004ac0c:
      iVar2 = FUN_ffffffff80cf4b80();
      if (iVar2 == 0) goto LAB_ffffffff80a34443;
      local_a8 = FUN_ffffffff809bc920
                           (0,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x79b)
      ;
      if ((int)local_a8 != 0) break;
      lVar7 = *in_GS_OFFSET;
      lVar6 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
      if (lVar6 == 0) {
        uVar13 = 0x7a1;
        goto LAB_ffffffff80a34459;
      }
      if ((uint)*param_3 == 0) {
        uVar4 = FUN_ffffffff8090c030(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),1);
LAB_ffffffff80a34842:
        local_a8 = (ulong)uVar4;
      }
      else {
        if (*(int *)(lVar6 + 0x313c) != 0) {
          uVar4 = FUN_ffffffff8090c170(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),1);
          goto LAB_ffffffff80a34842;
        }
        local_a8 = 0x23;
      }
      uVar13 = 0x7b0;
      goto LAB_ffffffff80a3488f;
    case 0xc004ac0d:
      uVar8 = *param_3;
      local_a8 = FUN_ffffffff809bc920
                           (0,0,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x6d3)
      ;
      if ((int)local_a8 == 0) {
        lVar7 = *in_GS_OFFSET;
        lVar6 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc));
        if (lVar6 == 0) {
          uVar13 = 0x6d9;
LAB_ffffffff80a34635:
          FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar13)
          ;
          local_a8 = 1;
        }
        else {
          local_98 = 0;
          bzero(&local_a0,8);
          lVar5 = FUN_ffffffff809bec50(lVar6 + 0x3158,(uint)uVar8 & 0xffff);
          if (lVar5 == 0) {
            uVar13 = 0x6e7;
            local_a8 = 0x16;
            if (0x2ffffff < *(uint *)(*(long *)(lVar7 + 8) + 0x5d8)) {
              local_a8 = 3;
            }
            goto LAB_ffffffff80a3488f;
          }
          uVar4 = FUN_ffffffff809bed90(lVar6 + 0x3158,lVar5,&local_98,&local_a0);
          local_a8 = (ulong)uVar4;
          FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x6ec);
          if (local_98 != 0 && uVar4 == 0) {
            local_90 = CONCAT62(uStack_9e,local_a0);
            iVar2 = FUN_ffffffff80a34be0(&local_90,local_98,8);
            local_a8 = 0;
            if ((iVar2 != 0) && (0x3ffffff < *(uint *)(*(long *)(lVar7 + 8) + 0x5d8))) {
              FUN_ffffffff80d2c550
                        (0,0,"[AMM] Access to invalid address : Addr=%#lx, Error=%d\n",local_98);
              uVar3 = FUN_ffffffff80640ab0(*(undefined4 *)(*(long *)(lVar7 + 8) + 0xbc),0,0);
              printf("[A53MM] metadbg_raise_exception_amm3: ret=%d\n",uVar3);
              local_a8 = 0;
            }
          }
        }
      }
      break;
    case 0xc004ac11:
      uVar8 = *param_3;
      local_a8 = FUN_ffffffff809bc920
                           (0,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x827)
      ;
      if ((int)local_a8 == 0) {
        lVar7 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc));
        if (lVar7 == 0) {
          uVar13 = 0x82d;
          goto LAB_ffffffff80a34459;
        }
        if ((uint)uVar8 <= ((uint)((ulong)*(undefined8 *)(lVar7 + 0x10) >> 0x2e) & 0x7fff)) {
          uVar4 = FUN_ffffffff80a19e50((uint)uVar8);
          uVar8 = (ulong)uVar4;
          uVar13 = 0x83b;
          goto LAB_ffffffff80a34659;
        }
        FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x834);
        goto switchD_ffffffff80a33aaa_caseD_c018ac08;
      }
      break;
    case 0xc004ac13:
      local_a8 = FUN_ffffffff809bc920
                           (0,1,"W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",0x8a1)
      ;
      if ((int)local_a8 == 0) {
        lVar7 = FUN_ffffffff80a2e5a0(*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc));
        if (lVar7 != 0) {
          *(uint *)(lVar7 + 0xa584) = (uint)((uint)*param_3 != 0);
          FUN_ffffffff8073cc60(&DAT_ffffffff83cb8c40);
          uVar13 = 0x8af;
          goto LAB_ffffffff80a341bd;
        }
        uVar13 = 0x8a7;
LAB_ffffffff80a34459:
        FUN_ffffffff809bcbf0("W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm.c",uVar13);
        local_a8 = 0xd;
      }
      break;
    default:
      if (param_2 == 0xc010ac0a) {
        iVar2 = FUN_ffffffff80cf4b80();
        if (iVar2 != 0) {
          if (__stack_chk_guard == local_38) {
            uVar8 = is_mapper_pt_pa_cdcc00
                              (*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),*param_3,
                               param_3 + 1);
            return uVar8;
          }
          goto LAB_ffffffff80a34bd4;
        }
        goto LAB_ffffffff80a34443;
      }
    case 0xc004ac02:
    case 0xc004ac03:
    case 0xc004ac04:
    case 0xc004ac05:
    case 0xc004ac06:
    case 0xc004ac07:
    case 0xc004ac09:
    case 0xc004ac0a:
    case 0xc004ac0b:
    case 0xc004ac0e:
    case 0xc004ac0f:
    case 0xc004ac10:
    case 0xc004ac12:
switchD_ffffffff80a33aaa_caseD_c018ac08:
      local_a8 = 0x16;
    }
  }
LAB_ffffffff80a34b31:
  if (__stack_chk_guard == local_38) {
    return local_a8;
  }
LAB_ffffffff80a34bd4:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

