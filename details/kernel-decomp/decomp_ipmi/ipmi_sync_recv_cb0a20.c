// ipmi_sync_recv_cb0a20 @ ffffffff80cb0a20  (PS5 kernel 14.22, Ghidra decompilation)


uint ipmi_sync_recv_cb0a20
               (long param_1,int param_2,uint param_3,undefined4 param_4,ulong param_5,long param_6,
               undefined8 param_7,undefined8 param_8,ushort *param_9,undefined4 *param_10,
               undefined8 *param_11,undefined4 *param_12,int param_13,uint *param_14,
               undefined8 *param_15)

{
  int *piVar1;
  long *plVar2;
  undefined4 uVar3;
  ulong uVar4;
  code *pcVar5;
  uint uVar6;
  undefined4 uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  char *pcVar14;
  int iVar15;
  ulong uVar16;
  long lVar17;
  undefined8 uVar18;
  ulong *puVar19;
  long *in_GS_OFFSET;
  ulong local_88;
  uint local_64;
  uint local_60 [2];
  undefined1 local_58 [4];
  uint local_54;
  undefined8 local_50;
  undefined8 local_48;
  long local_40;
  long local_38;
  
  uVar16 = (ulong)param_3;
  local_38 = __stack_chk_guard;
  local_40 = 0;
  bzero(local_60,0x10);
  uVar6 = ipmi_acquire_kid(param_2,0x8004,&local_40,0x3ffffff);
  if (uVar6 == 0) {
    if (param_13 != 0) {
      FUN_ffffffff80b67ac0(param_11,*(undefined8 *)(local_40 + 0x18),0x20);
    }
    FUN_ffffffff80e2b5f0
              (param_1,0xa70a,*(undefined4 *)param_9,param_2,*param_10,param_4,uVar16,param_13,
               param_11);
    iVar15 = FUN_ffffffff80d2f940();
    pcVar5 = DAT_ffffffff83e369a0;
    if ((iVar15 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff82ac5cc0,DAT_ffffffff83e369a0);
      }
      (*pcVar5)(8,2,0xa70a,*param_11,param_11[1],param_11[2],param_11[3],
                (ulong)*param_9 | CONCAT44(*param_10,param_2 << 0x10) & 0xffffffffffff,
                CONCAT44(param_3,param_4),param_13);
    }
    FUN_ffffffff80e78f30(*(undefined8 *)(local_40 + 0x28),0,0,0);
    lVar11 = local_40;
    lVar17 = *(long *)(*(long *)(local_40 + 0x28) + 0x460);
    if (lVar17 == 0) {
      uVar7 = 0xffffffff;
    }
    else {
      uVar7 = *(undefined4 *)(lVar17 + 8);
    }
    lVar12 = 0;
    *param_10 = uVar7;
    uVar7 = *(undefined4 *)(*(long *)(local_40 + 0x28) + 0x3c);
    *(undefined4 *)param_9 = *(undefined4 *)(*(long *)(local_40 + 0x28) + 0x38);
    uVar6 = 0;
    lVar17 = *(long *)(local_40 + 0x28);
    uVar9 = (uint)param_5;
    if (uVar9 != 0) {
      do {
        uVar4 = *(ulong *)(param_6 + 8 + (long)(int)uVar6 * 0x18);
        if (*(ulong *)(lVar17 + 0x68) < uVar4) {
          FUN_ffffffff80e798b0(lVar17,0,0);
          ipmi_release_kid(param_2,0x8004,0);
          uVar18 = *(undefined8 *)(param_6 + (long)(int)uVar6 * 0x18 + 8);
          param_14[4] = 0;
          param_14[5] = 0;
          *(byte *)param_14 = (byte)*param_14 | 0x47;
          *(undefined8 *)(param_14 + 2) = uVar18;
          goto LAB_ffffffff80cb0d11;
        }
        lVar12 = lVar12 + uVar4;
        uVar6 = uVar6 + 1;
      } while (uVar9 != uVar6);
    }
    uVar13 = param_5 & 0xffffffff;
    uVar4 = lVar12 + uVar13 * 4;
    if (*(ulong *)(lVar17 + 0x68) < uVar4) {
      FUN_ffffffff80e798b0(lVar17,0,0);
      ipmi_release_kid(param_2,0x8004,0);
      param_14[4] = 0;
      param_14[5] = 0;
      *(byte *)param_14 = (byte)*param_14 | 0x48;
      *(ulong *)(param_14 + 2) = uVar4;
LAB_ffffffff80cb0d11:
      uVar6 = 0x16;
    }
    else if ((*(uint *)(lVar17 + 0x20) & 0xffff0004) == 0x4020004) {
      uVar6 = *(uint *)(lVar17 + 0x58);
      if (param_3 == 0x10) {
        if ((ulong)uVar6 != 0) {
          uVar16 = 0;
          do {
            if (*(int *)(lVar17 + 0x3b8 + uVar16 * 4) == *(int *)(param_1 + 0x9c)) {
              if (uVar16 != 0x10) {
                local_88 = uVar16 & 0xffffffff;
                goto LAB_ffffffff80cb0db3;
              }
              break;
            }
            uVar16 = uVar16 + 1;
          } while (uVar6 != uVar16);
        }
        if ((*(byte *)(param_15 + 4) & 1) != 0) {
          FUN_ffffffff80e2d1d0(local_40,param_15);
          FUN_ffffffff8074b3f0(*(long *)(lVar11 + 0x28) + 0x438,param_15);
          lVar17 = *(long *)(local_40 + 0x28);
        }
        FUN_ffffffff80e798b0(lVar17,0,0);
        ipmi_release_kid(param_2,0x8004,0);
        uVar6 = 3;
        param_14[4] = 0;
        param_14[5] = 0;
        *(byte *)param_14 = (byte)*param_14 | 0x3e;
        param_14[2] = 0;
        param_14[3] = 0;
      }
      else {
        if (uVar6 <= param_3) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0
                    (0xffffffff80cb1575,(long)param_2,
                     *(undefined4 *)(*(long *)(local_40 + 0x28) + 0x58),uVar16);
          FUN_ffffffff80ec8050
                    (0x30,
                     "receiveInvokeSyncMethodRes(0x%08x), syncMaxOutstanding(%d) <= syncChannelIndex(%d)"
                     ,param_2,*(undefined4 *)(*(long *)(local_40 + 0x28) + 0x58),uVar16);
                    /* WARNING: Does not return */
          pcVar5 = (code *)invalidInstructionException();
          (*pcVar5)();
        }
        local_88 = uVar16;
        if (*(int *)(lVar17 + 0x3b8 + uVar16 * 4) != *(int *)(param_1 + 0x9c)) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a01a10
                    (0xffffffff80cb15bc,(long)*(int *)(param_1 + 0x9c),param_1 + 0x294,(long)param_2
                     ,*(undefined8 *)(local_40 + 0x18),uVar16,
                     *(undefined4 *)(*(long *)(local_40 + 0x28) + 0x3b8 + uVar16 * 4));
          FUN_ffffffff80ec8050
                    (0x34,
                     "[0x%08x:%s] receiveInvokeSyncMethodRes(0x%08x:%s), syncSlotInUseTid[%d]=0x%08x"
                     ,*(undefined4 *)(param_1 + 0x9c),param_1 + 0x294,param_2,
                     *(undefined8 *)(local_40 + 0x18),uVar16,
                     *(undefined4 *)(*(long *)(local_40 + 0x28) + 0x3b8 + uVar16 * 4));
                    /* WARNING: Does not return */
          pcVar5 = (code *)invalidInstructionException();
          (*pcVar5)();
        }
LAB_ffffffff80cb0db3:
        uVar3 = *(undefined4 *)(lVar17 + 0x478 + uVar16 * 0x18);
        uVar6 = *(uint *)(param_15 + 4);
        if (*(int *)((long)param_15 + 0x24) == 0xffff) {
          if ((uVar6 & 1) != 0) {
            FUN_ffffffff80a01050();
            FUN_ffffffff80a00f10(0xffffffff80cb1640);
            pcVar14 = "pBlockTimeInfo->flags & BLOCK_TIME_INFO_FLAG_LINKED";
            uVar18 = 0x38;
            goto LAB_ffffffff80cb167c;
          }
          *(uint *)(param_15 + 4) = uVar6 | 1;
          *param_15 = 0;
          param_15[1] = *(undefined8 *)(*(long *)(local_40 + 0x28) + 0x440);
          **(undefined8 **)(*(long *)(local_40 + 0x28) + 0x440) = param_15;
          *(undefined8 **)(*(long *)(local_40 + 0x28) + 0x440) = param_15;
        }
        else if ((uVar6 & 1) == 0) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a00f10(0xffffffff80cb165f);
          pcVar14 = "!(pBlockTimeInfo->flags & BLOCK_TIME_INFO_FLAG_LINKED)";
          uVar18 = 0x3c;
LAB_ffffffff80cb167c:
          FUN_ffffffff80ec8050(uVar18,pcVar14);
                    /* WARNING: Does not return */
          pcVar5 = (code *)invalidInstructionException();
          (*pcVar5)();
        }
        *(int *)((long)param_15 + 0x24) = (int)local_88 + 0x100;
        *(undefined4 *)(param_15 + 5) = param_4;
        *(undefined4 *)((long)param_15 + 0x2c) = *(undefined4 *)param_9;
        FUN_ffffffff80e798b0(*(undefined8 *)(local_40 + 0x28),0,0);
        ipmi_release_kid(param_2,0x8004,0);
        if (uVar9 == 0) {
          lVar17 = 0x10;
        }
        else {
          lVar17 = 0x10;
          lVar11 = 0;
          do {
            plVar2 = (long *)(param_6 + 8 + lVar11);
            lVar11 = lVar11 + 0x18;
            lVar17 = lVar17 + 4 + *plVar2;
          } while (uVar13 * 0x18 != lVar11);
        }
        uVar18 = 0;
        uVar8 = FUN_ffffffff805a9600(uVar3,lVar17,0,&local_48,&local_50,param_2,uVar7);
        if (uVar8 == 0) {
          FUN_ffffffff805a7ec0(local_60,local_48,0,0x10);
          if (((local_60[0] & 0xffffffef) == 0x42) && (local_54 == uVar9)) {
            if (uVar9 != 0) {
              iVar15 = 0x10;
              uVar16 = 0;
              puVar19 = (ulong *)(param_6 + 0x10);
              do {
                iVar10 = FUN_ffffffff805a7ec0(&local_64,local_48,iVar15,4);
                if (iVar10 != 0) {
                  param_14[4] = 0xa0020320;
                  param_14[5] = 0;
                  *(byte *)param_14 = (byte)*param_14 | 0x42;
                  *(ulong *)(param_14 + 2) = uVar16;
                  iVar15 = FUN_ffffffff805a9800(local_50);
                  uVar6 = 0x59;
                  if (iVar15 == 0) goto LAB_ffffffff80cb11be;
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01710(0xffffffff80cb147c,(long)param_2,(long)iVar15);
                  pcVar14 = "receiveInvokeSyncMethodRes(0x%08x) -> cancelReceiveChannel()=%d";
                  uVar18 = 0x44;
                  goto LAB_ffffffff80cb172e;
                }
                if (puVar19[-1] < (ulong)local_64) {
                  iVar15 = FUN_ffffffff805a9800(local_50);
                  if (iVar15 == 0) {
                    uVar16 = puVar19[-1];
                    uVar6 = 0x59;
                    param_14[4] = 0xa002031f;
                    param_14[5] = 0;
                    *(byte *)param_14 = (byte)*param_14 | 0x43;
                    *(ulong *)(param_14 + 2) = (ulong)local_64 | uVar16 << 0x20;
                    goto LAB_ffffffff80cb11be;
                  }
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01710(0xffffffff80cb16db,(long)param_2,(long)iVar15);
                  pcVar14 = "receiveInvokeSyncMethodRes(0x%08x) -> cancelReceiveChannel()=%d";
                  uVar18 = 0x48;
                  goto LAB_ffffffff80cb172e;
                }
                uVar9 = FUN_ffffffff805a8070(puVar19[-2],local_48,iVar15 + 4);
                if (uVar9 != 0) {
                  iVar15 = FUN_ffffffff805a9800(local_50);
                  if (iVar15 != 0) {
                    FUN_ffffffff80a01050();
                    FUN_ffffffff80a01710(0xffffffff80cb1703,(long)param_2,(long)iVar15);
                    pcVar14 = "receiveInvokeSyncMethodRes(0x%08x) -> cancelReceiveChannel()=%d";
                    uVar18 = 0x4c;
                    goto LAB_ffffffff80cb172e;
                  }
                  uVar6 = 0x59;
                  if (uVar9 != 0xc) {
                    uVar6 = uVar9;
                  }
                  param_14[4] = 0xa002031f;
                  param_14[5] = 0;
                  *(byte *)param_14 = (byte)*param_14 | 0x44;
                  *(ulong *)(param_14 + 2) = uVar16;
                  goto LAB_ffffffff80cb11be;
                }
                uVar16 = uVar16 + 1;
                *puVar19 = (ulong)local_64;
                iVar15 = iVar15 + 4 + local_64;
                puVar19 = puVar19 + 3;
              } while (uVar16 < local_54);
            }
            iVar15 = FUN_ffffffff805a9900(local_50,local_48);
            if (iVar15 != 0) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01710(0xffffffff80cb16b3,(long)param_2,(long)iVar15);
              pcVar14 = "receiveInvokeSyncMethodRes(0x%08x) -> endReceiveChannel()=%d";
              uVar18 = 0x50;
              goto LAB_ffffffff80cb172e;
            }
            uVar6 = FUN_ffffffff80cb2b50(local_58,param_7,4);
            if (uVar6 == 0) {
              uVar6 = FUN_ffffffff80cb2b50(param_6,param_8,uVar13 * 0x18);
              if (uVar6 == 0) {
                uVar6 = 0;
                *param_12 = 0;
              }
              else {
                param_14[4] = 0xa002031f;
                param_14[5] = 0;
                *(byte *)param_14 = (byte)*param_14 | 0x46;
                *(undefined8 *)(param_14 + 2) = param_8;
              }
            }
            else {
              param_14[4] = 0xa002031f;
              param_14[5] = 0;
              *(byte *)param_14 = (byte)*param_14 | 0x45;
              *(undefined8 *)(param_14 + 2) = param_7;
            }
          }
          else {
            printf("[IPMIMGR](%d):ERROR: ",0x409);
            printf("[0x%04x:0x%08x][%s] receiveInvokeSyncMethodRes(0x%08x), packetType=0x%08x, numOutData(%d) != pArg->numOutData(%d)\n"
                   ,*(undefined4 *)(*(long *)(param_1 + 8) + 0xbc),*(undefined4 *)(param_1 + 0x9c),
                   param_1 + 0x294,param_2,local_60[0],local_54,param_5);
            param_14[4] = 0xa0020320;
            param_14[5] = 0;
            *(byte *)param_14 = (byte)*param_14 | 0x41;
            *(ulong *)(param_14 + 2) = CONCAT44(local_60[0],local_54);
            iVar15 = FUN_ffffffff805a9800(local_50);
            uVar6 = 0x59;
            if (iVar15 != 0) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01710(0xffffffff80cb1685,(long)param_2,0x59);
              pcVar14 = "receiveInvokeSyncMethodRes(0x%08x) -> cancelReceiveChannel()=%d";
              uVar18 = 0x40;
              iVar15 = 0x59;
LAB_ffffffff80cb172e:
              FUN_ffffffff80ec8050(uVar18,pcVar14,param_2,iVar15);
                    /* WARNING: Does not return */
              pcVar5 = (code *)invalidInstructionException();
              (*pcVar5)();
            }
          }
        }
        else {
          uVar6 = 0x40;
          if (uVar8 == 0x59) {
            printf("[IPMIMGR](%d):ERROR: ",0x3e0);
            printf("[0x%04x:0x%08x:%s] receiveInvokeSyncMethodRes(0x%08x:%s) -> beginReceiveChannel(0x%08x, %zu)=%d\n"
                   ,*(undefined4 *)(*(long *)(param_1 + 8) + 0xbc),*(undefined4 *)(param_1 + 0x9c),
                   param_1 + 0x294,param_2,param_11,uVar3,lVar17,0x59);
            uVar6 = 0x3f;
            uVar18 = 0xa002031f;
          }
          *(undefined8 *)(param_14 + 4) = uVar18;
          *param_14 = *param_14 | uVar6;
          *(long *)(param_14 + 2) = lVar17;
          uVar6 = uVar8;
          if (uVar8 == 0x55) {
            uVar6 = 3;
          }
          if (uVar8 == 2) {
            uVar6 = 3;
          }
          if (uVar6 == 4) {
            *(undefined4 *)(param_1 + 0x398) = 3;
            uVar6 = 4;
          }
        }
LAB_ffffffff80cb11be:
        iVar15 = ipmi_acquire_kid(param_2,0x8004,&local_40,0x3ffffff);
        if (iVar15 == 0) {
          LOCK();
          *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
          UNLOCK();
          FUN_ffffffff80e78f30(*(undefined8 *)(local_40 + 0x28),0,0,0);
          if ((uVar6 != 4) &&
             ((*(uint *)(*(long *)(local_40 + 0x28) + 0x20) & 0xffff0004) == 0x4020004)) {
            if ((*(long *)(param_14 + 4) == 0) && ((3 < uVar6 || (uVar6 == 1)))) {
              printf("[IPMIMGR](%d):ERROR: ",0x486);
              printf("[0x%08x] receiveInvokeSyncMethodRes(%s)=%d\n",*(undefined4 *)(param_1 + 0x9c),
                     *(undefined8 *)(local_40 + 0x18),uVar6);
            }
            FUN_ffffffff80cb29a0(local_40,local_88);
          }
          if ((*(byte *)(param_15 + 4) & 1) != 0) {
            FUN_ffffffff80e2d1d0(local_40,param_15);
            FUN_ffffffff8074b3f0(*(long *)(local_40 + 0x28) + 0x438,param_15);
          }
          FUN_ffffffff80e798b0(*(undefined8 *)(local_40 + 0x28),0,0);
          LOCK();
          piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
          iVar15 = *piVar1;
          *piVar1 = *piVar1 + -1;
          UNLOCK();
          if (iVar15 == -0x7fffffff) {
            FUN_ffffffff808c3e40();
          }
          ipmi_release_kid(param_2,0x8004,0);
        }
      }
    }
    else {
      if ((*(byte *)(param_15 + 4) & 1) != 0) {
        FUN_ffffffff80e2d1d0(local_40,param_15);
        FUN_ffffffff8074b3f0(*(long *)(lVar11 + 0x28) + 0x438,param_15);
        lVar17 = *(long *)(local_40 + 0x28);
      }
      FUN_ffffffff80e798b0(lVar17,0,0);
      ipmi_release_kid(param_2,0x8004,0);
      uVar6 = 3;
      uVar9 = *(uint *)(*(long *)(local_40 + 0x28) + 0x20);
      param_14[4] = 0;
      param_14[5] = 0;
      *(byte *)param_14 = (byte)*param_14 | 0x3d;
      *(ulong *)(param_14 + 2) = (ulong)uVar9;
    }
  }
  else {
    param_14[4] = 0xa002031f;
    param_14[5] = 0;
    *(byte *)param_14 = (byte)*param_14 | 0x3c;
    param_14[2] = 0;
    param_14[3] = 0;
  }
  iVar15 = uVar6 + 0x80020000;
  if (uVar6 == 0) {
    iVar15 = 0;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0xa70b,*(undefined4 *)param_9,param_2,*param_10,iVar15,*param_14,
             *(undefined8 *)(param_14 + 2),param_11);
  iVar10 = FUN_ffffffff80d2f940();
  pcVar5 = DAT_ffffffff83e369a0;
  if ((iVar10 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82ac5ce0,DAT_ffffffff83e369a0);
    }
    (*pcVar5)(8,2,0xa70b,*param_11,param_11[1],param_11[2],param_11[3],
              (ulong)*param_9 | CONCAT44(*param_10,param_2 << 0x10) & 0xffffffffffff,
              CONCAT44(*param_14,iVar15),*(undefined8 *)(param_14 + 2));
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  return uVar6;
}

