// ipmicmd_809cea20 @ ffffffff809cea20  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_809cea20(long param_1,int param_2,uint *param_3,undefined4 *param_4)

{
  int *piVar1;
  code *pcVar2;
  bool bVar3;
  int iVar4;
  ulong uVar5;
  uint uVar6;
  long lVar7;
  undefined8 uVar8;
  undefined4 uVar9;
  uint uVar10;
  int iVar11;
  long lVar12;
  ulong uVar13;
  long *in_GS_OFFSET;
  ulong local_128;
  long local_118;
  undefined4 local_100;
  ulong local_f8;
  ulong local_f0;
  uint local_e4;
  ulong local_e0;
  long local_d8;
  long *local_d0;
  uint local_c8;
  undefined4 local_c4;
  undefined4 local_c0;
  undefined8 local_b8;
  ulong local_b0;
  long local_a8;
  long local_a0;
  long local_98;
  undefined8 local_90;
  byte local_78;
  int local_74;
  undefined4 local_6c;
  int local_68;
  undefined4 uStack_64;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_118 = 0xa002031f;
  FUN_ffffffff8074b350(&local_98);
  local_c8 = 0;
  local_58 = 0;
  if ((param_3[4] & 3) - 1 < 2) {
    if ((~param_3[4] & 0x30) == 0) {
      uVar10 = 0x4900001;
      uVar9 = 0xffffffff;
      local_f8 = 0x16;
      uVar13 = 0;
      local_100 = 0xffffffff;
    }
    else {
      lVar12 = *(long *)(param_3 + 8);
      if (lVar12 == 0) {
        local_f0 = 0;
        local_128 = 0;
LAB_ffffffff809cebfd:
        local_f8 = ipmi_acquire_kid(param_2,0x8004,&local_a0,0x3ffffff);
        if ((int)local_f8 == 0) {
          iVar4 = *(int *)(local_a0 + 0x20);
          FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_a0 + 0x18),0x20);
          FUN_ffffffff80e78f30(*(undefined8 *)(local_a0 + 0x28),0,0,0);
          do {
            lVar12 = *(long *)(local_a0 + 0x28);
            if (*(long *)(lVar12 + 0x460) == 0) {
              uVar9 = 0xffffffff;
            }
            else {
              uVar9 = *(undefined4 *)(*(long *)(lVar12 + 0x460) + 8);
            }
            uVar13 = (ulong)*(uint *)(lVar12 + 0x20);
            local_100 = *(undefined4 *)(lVar12 + 0x38);
            if ((*(uint *)(lVar12 + 0x20) & 0xffff0004) != 0x4020004) {
              lVar12 = 0;
              bVar3 = false;
              local_f8 = 3;
              uVar10 = 0x4900004;
LAB_ffffffff809cf352:
              FUN_ffffffff80e798b0(*(undefined8 *)(local_a0 + 0x28),0,0);
              goto LAB_ffffffff809cf366;
            }
            uVar10 = *param_3;
            uVar13 = (ulong)uVar10;
            if (*(uint *)(lVar12 + 400) <= uVar10) {
              local_f8 = 0x16;
              uVar10 = 0x4900005;
LAB_ffffffff809cf264:
              bVar3 = false;
              lVar12 = 0xa002031f;
              goto LAB_ffffffff809cf352;
            }
            lVar7 = uVar13 * 0x20;
            if (((*(byte *)(lVar12 + 0x1d4 + lVar7) & 0x10) != 0) &&
               (uVar13 = (ulong)*(uint *)(lVar12 + lVar7 + 0x1d0), uVar13 != 0)) {
              local_f8 = 1;
              uVar10 = 0x4900006;
              goto LAB_ffffffff809cf264;
            }
            uVar13 = *(ulong *)(lVar12 + 0x1c8 + lVar7);
            uVar5 = *(ulong *)(param_3 + 2);
            uVar6 = param_3[4];
            if ((uVar6 & 1) == 0) {
              if ((uVar5 & uVar13) == 0) goto LAB_ffffffff809ced75;
LAB_ffffffff809cf0f9:
              local_e0 = uVar13;
              if ((uVar6 & 0x10) == 0) {
                if ((uVar6 & 0x20) != 0) {
                  *(ulong *)(lVar12 + lVar7 + 0x1c8) = ~uVar5 & uVar13;
                }
              }
              else {
                *(undefined8 *)(lVar12 + lVar7 + 0x1c8) = 0;
              }
LAB_ffffffff809cf342:
              uVar10 = 0x4900000;
              uVar13 = 0;
              lVar12 = 0;
              bVar3 = false;
              local_f8 = 0;
              goto LAB_ffffffff809cf352;
            }
            if ((uVar5 & uVar13) == uVar5) goto LAB_ffffffff809cf0f9;
LAB_ffffffff809ced75:
            local_74 = uVar10 + 0x400;
            local_78 = local_78 | 1;
            local_98 = 0;
            local_90 = *(undefined8 *)(*(long *)(local_a0 + 0x28) + 0x440);
            **(long **)(*(long *)(local_a0 + 0x28) + 0x440) = (long)&local_98;
            *(long **)(*(long *)(local_a0 + 0x28) + 0x440) = &local_98;
            local_6c = local_100;
            iVar11 = FUN_ffffffff80817330(param_2,0x8004,1);
            if (iVar11 == 1) {
              FUN_ffffffff80e798b0(*(undefined8 *)(local_a0 + 0x28),0,0);
              FUN_ffffffff80c7de80(local_a0);
              ipmi_free_kid(local_a0);
              local_f8 = 2;
              uVar10 = 0x4900007;
LAB_ffffffff809cf19c:
              uVar13 = 0;
              lVar12 = 0;
              bVar3 = false;
              goto LAB_ffffffff809cf38d;
            }
            lVar12 = *in_GS_OFFSET;
            local_c4 = *(undefined4 *)(lVar12 + 0x9c);
            uVar6 = 0x400;
            local_c0 = *(undefined4 *)(*(long *)(lVar12 + 8) + 0xbc);
            uVar10 = param_3[4];
            local_c8 = (uint)((uVar10 & 1) == 0) * 0x100 + 0x101;
            if (((uVar10 & 0x10) != 0) || (uVar6 = 0x800, (uVar10 & 0x20) != 0)) {
              local_c8 = uVar6 | local_c8;
            }
            local_b8 = *(undefined8 *)(param_3 + 2);
            local_b0 = 0;
            lVar7 = (ulong)*param_3 * 0x20;
            if ((*(byte *)(*(long *)(local_a0 + 0x28) + 0x1d4 + lVar7) & 1) == 0) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a00f10(0xffffffff809cf893);
              FUN_ffffffff80ec8050
                        (0x10,"syscallWaitEventFlag(), EVENT_FLAG_ATTR_PRIO not supported.");
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
            local_d8 = 0;
            local_d0 = *(long **)(*(long *)(local_a0 + 0x28) + 0x1c0 + lVar7);
            **(long **)(*(long *)(local_a0 + 0x28) + 0x1c0 + lVar7) = (long)&local_d8;
            *(long **)(*(long *)(local_a0 + 0x28) + 0x1c0 + (ulong)*param_3 * 0x20) = &local_d8;
            piVar1 = (int *)(*(long *)(local_a0 + 0x28) + 0x1d0 + (ulong)*param_3 * 0x20);
            *piVar1 = *piVar1 + 1;
            iVar11 = FUN_ffffffff8076acb0(4);
            uVar10 = FUN_ffffffff80e322f0
                               (&local_d8,*(undefined8 *)(local_a0 + 0x28),0x3000,"IpmWEf0",
                                DAT_ffffffff83b603d0 * local_f0,0,0x100);
            if (iVar11 != -1) {
              FUN_ffffffff8076ada0(iVar11);
            }
            local_f8 = (ulong)uVar10;
            if (uVar10 == 0xffffffff) {
              local_f8 = 4;
            }
            iVar11 = ipmi_acquire_kid(param_2,0x8004,&local_a8,0x3ffffff);
            if (iVar11 != 0) {
              local_f8 = 0xd;
              uVar10 = 0x4900008;
              goto LAB_ffffffff809cf19c;
            }
            if (*(int *)(local_a8 + 0x20) != iVar4) {
              local_f8 = 0xd;
              uVar10 = 0x4900009;
              if ((local_c8 & 1) != 0) {
                do {
                  FUN_ffffffff80e322f0(&local_d8,0,0,"IpmWEf1",DAT_ffffffff83b603d0,0,0x100);
                } while ((local_c8 & 1) != 0);
              }
              uVar13 = 0;
              lVar12 = 0;
              bVar3 = false;
LAB_ffffffff809cf366:
              FUN_ffffffff80817330(param_2,0x8004,0);
              goto LAB_ffffffff809cf38d;
            }
            FUN_ffffffff80e78f30(*(undefined8 *)(local_a0 + 0x28),0,0,0);
            uVar10 = *(uint *)(*(long *)(local_a0 + 0x28) + 0x20);
            uVar13 = (ulong)uVar10;
            if ((uVar10 & 0x20000000) != 0) {
              bVar3 = false;
              local_f8 = 0xd;
              uVar10 = 0x490000a;
LAB_ffffffff809cf315:
              lVar12 = 0;
              goto LAB_ffffffff809cf352;
            }
            if ((local_78 & 1) != 0) {
              FUN_ffffffff80e2d1d0(local_a0,&local_98);
              FUN_ffffffff8074b3f0(*(long *)(local_a0 + 0x28) + 0x438,&local_98);
            }
            uVar13 = (ulong)(int)local_c8;
            if (((int)local_f8 != 0) || ((local_c8 & 1) == 0)) {
              if ((uVar13 & 8) != 0) {
                bVar3 = true;
                local_e0 = local_b0;
                local_f8 = 0x55;
                uVar10 = 0x490000b;
                goto LAB_ffffffff809cf315;
              }
              if ((local_c8 & 0x60) != 0) {
                bVar3 = true;
                lVar12 = 0;
                local_e0 = local_b0;
                local_f8 = 3;
                uVar10 = 0x490000c;
                goto LAB_ffffffff809cf352;
              }
              if (((int)local_f8 == 0) || ((local_c8 & 1) == 0)) {
                local_e0 = local_b0;
                goto LAB_ffffffff809cf342;
              }
              local_c8 = local_c8 & 0xffffff96;
              if (local_d8 == 0) {
                if ((long *)*local_d0 != &local_d8) {
LAB_ffffffff809cf94f:
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a017c0(0xffffffff809cf94f,&local_d8,local_d0,*local_d0);
                  uVar8 = 0x20;
                  goto LAB_ffffffff809cf8f1;
                }
                *(long **)(*(long *)(local_a0 + 0x28) + 0x1c0 + (ulong)*param_3 * 0x20) = local_d0;
              }
              else {
                if (*(long **)(local_d8 + 8) != &local_d8) {
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01880
                            (0xffffffff809cf98c,&local_d8,local_d8,*(undefined8 *)(local_d8 + 8),
                             &local_d8);
                  uVar8 = 0x1c;
                  goto LAB_ffffffff809cf93c;
                }
                if ((long *)*local_d0 != &local_d8) goto LAB_ffffffff809cf94f;
                *(long **)(local_d8 + 8) = local_d0;
              }
              bVar3 = true;
              uVar13 = 0;
              lVar12 = 0;
              *local_d0 = local_d8;
              piVar1 = (int *)(*(long *)(local_a0 + 0x28) + 0x1d0 + (ulong)*param_3 * 0x20);
              *piVar1 = *piVar1 + -1;
              local_e0 = *(ulong *)(*(long *)(local_a0 + 0x28) + 0x1c8 + (ulong)*param_3 * 0x20);
              uVar10 = 0x490000d;
              goto LAB_ffffffff809cf352;
            }
            printf("[IPMIMGR](%d): ",0x1a9);
            printf("[0x%08x:%s] WARNING: syscallWaitEventFlag(), unexpected waking up.\n",
                   *(undefined4 *)(lVar12 + 0x9c),lVar12 + 0x294);
            local_c8 = local_c8 & 0xfffffffe;
            if (local_d8 == 0) {
              if ((long *)*local_d0 == &local_d8) {
                *(long **)(*(long *)(local_a0 + 0x28) + 0x1c0 + (ulong)*param_3 * 0x20) = local_d0;
                goto LAB_ffffffff809cec95;
              }
LAB_ffffffff809cf8b9:
              FUN_ffffffff80a01050();
              FUN_ffffffff80a017c0(0xffffffff809cf8b9,&local_d8,local_d0,*local_d0);
              uVar8 = 0x18;
LAB_ffffffff809cf8f1:
              FUN_ffffffff80ec8050
                        (uVar8,
                         "Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                         &local_d8,local_d0,*local_d0);
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
            if (*(long **)(local_d8 + 8) != &local_d8) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01880
                        (0xffffffff809cf900,&local_d8,local_d8,*(undefined8 *)(local_d8 + 8),
                         &local_d8);
              uVar8 = 0x14;
LAB_ffffffff809cf93c:
              FUN_ffffffff80ec8050
                        (uVar8,
                         "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                         ,&local_d8,local_d8,*(undefined8 *)(local_d8 + 8),&local_d8);
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
            if ((long *)*local_d0 != &local_d8) goto LAB_ffffffff809cf8b9;
            *(long **)(local_d8 + 8) = local_d0;
LAB_ffffffff809cec95:
            *local_d0 = local_d8;
            piVar1 = (int *)(*(long *)(local_a0 + 0x28) + 0x1d0 + (ulong)*param_3 * 0x20);
            *piVar1 = *piVar1 + -1;
          } while( true );
        }
        local_100 = 0xffffffff;
        uVar10 = 0x4900003;
        uVar13 = 0;
        lVar12 = 0xa002031f;
        bVar3 = false;
        uVar9 = 0xffffffff;
LAB_ffffffff809cf38d:
        if (((bVar3) || ((int)local_f8 == 0)) && (lVar7 = *(long *)(param_3 + 6), lVar7 != 0)) {
          FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
          uVar5 = copyout(&local_e0,lVar7,8);
          if ((int)uVar5 != 0) {
            uVar13 = *(ulong *)(param_3 + 6);
            lVar12 = 0xa002031f;
            uVar10 = uVar10 | 0xe;
            local_f8 = uVar5;
          }
        }
        if (*(long *)(param_3 + 8) == 0) {
          local_118 = lVar12;
        }
        else {
          FUN_ffffffff80cf7160(&local_68);
          uVar5 = local_60 / 1000 + CONCAT44(uStack_64,local_68) * 1000000;
          local_68 = 0;
          if (uVar5 < local_128) {
            local_68 = (int)local_128 - (int)uVar5;
          }
          uVar8 = *(undefined8 *)(param_3 + 8);
          FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
          uVar5 = copyout(&local_68,uVar8,4);
          if ((int)uVar5 == 0) {
            iVar4 = (int)local_f8;
            local_118 = lVar12;
            goto joined_r0xffffffff809cf4dc;
          }
          uVar13 = *(ulong *)(param_3 + 6);
          uVar10 = 0x490000f;
          local_f8 = uVar5;
        }
        iVar4 = (int)local_f8;
      }
      else {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
        local_f8 = copyin(lVar12,&local_e4,4);
        iVar4 = (int)local_f8;
        if (iVar4 == 0) {
          FUN_ffffffff80cf7160(&local_68);
          local_128 = local_60 / 1000 + CONCAT44(uStack_64,local_68) * 1000000 + (ulong)local_e4;
          local_f0 = (ulong)((local_e4 / 1000 + 1) -
                            (uint)((local_e4 * 0x26e978d5 >> 3 | local_e4 * -0x60000000) < 0x418938)
                            );
          goto LAB_ffffffff809cebfd;
        }
        uVar13 = *(ulong *)(param_3 + 8);
        local_100 = 0xffffffff;
        uVar10 = 0x4900002;
        uVar9 = 0xffffffff;
      }
joined_r0xffffffff809cf4dc:
      if (iVar4 == 0x23) goto joined_r0xffffffff809cf504;
      if ((int)local_f8 == 0) {
        *param_4 = 0;
        local_f8 = 0;
        goto joined_r0xffffffff809cf504;
      }
    }
  }
  else {
    uVar13 = 0;
    printf("[IPMIMGR](%d):ERROR: ",0xba);
    printf("[0x%08x] syscallWaitEventFlag(0x%08x), waitMode=0x%08x\n",
           *(undefined4 *)(param_1 + 0x9c),param_2,param_3[4]);
    uVar10 = 0x4900000;
    uVar9 = 0xffffffff;
    local_f8 = 0x16;
    local_100 = 0xffffffff;
  }
  iVar11 = (int)local_f8 + -0x7ffe0000;
  FUN_ffffffff80e2b5f0(*in_GS_OFFSET,0x2718,local_100,param_2,uVar9,iVar11,uVar10,uVar13,&local_58);
  iVar4 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar4 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82764860,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x2718,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)(ushort)local_100 | CONCAT44(uVar9,param_2 << 0x10) & 0xffffffffffff,
              CONCAT44(uVar10,iVar11),uVar13);
  }
joined_r0xffffffff809cf504:
  if ((local_118 != 0) &&
     (lVar12 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar12 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar12 + 0x9c),lVar12 + 0x294,local_118,uVar10,uVar13);
    FUN_ffffffff80eccfe0(lVar12,local_118);
  }
  if ((local_c8 & 1) != 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a017c0(0xffffffff809cf7f0,(long)param_2,&local_58,(long)(int)local_c8);
    FUN_ffffffff80ec8050
              (0x24,"syscallWaitEventFlag(0x%08x:%s), selfWaiterCB.flags=0x%08x",param_2,&local_58,
               local_c8);
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  if ((local_78 & 1) != 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710(0xffffffff809cf83b,(long)param_2,&local_58);
    FUN_ffffffff80ec8050
              (0x28,"syscallWaitEventFlag(0x%08x:%s), BlockTimeInfo still linked.",param_2,&local_58
              );
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return local_f8;
}

