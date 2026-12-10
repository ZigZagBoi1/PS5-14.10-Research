// ipmi_sync_send_cafd80 @ ffffffff80cafd80  (PS5 kernel 14.22, Ghidra decompilation)


int ipmi_sync_send_cafd80
              (long param_1,int param_2,undefined4 param_3,uint param_4,uint param_5,long param_6,
              long param_7,int *param_8,int param_9,ushort *param_10,undefined4 *param_11,
              undefined8 *param_12,undefined4 *param_13,uint *param_14,undefined8 *param_15)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  code *pcVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  undefined4 uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  ulong uVar12;
  ulong uVar13;
  long lVar14;
  char *pcVar15;
  undefined8 uVar16;
  long lVar17;
  long lVar18;
  long lVar19;
  ulong uVar20;
  int *piVar21;
  undefined8 uVar22;
  ulong uVar23;
  long *in_GS_OFFSET;
  ulong local_4e8;
  undefined8 local_4a0;
  undefined8 local_498;
  long local_490;
  undefined1 local_488 [1032];
  undefined8 local_80;
  undefined4 local_78;
  undefined4 local_74;
  uint local_70;
  uint local_6c;
  ulong local_68;
  uint local_60;
  undefined4 local_5c;
  int local_50;
  undefined4 local_4c;
  long local_38;
  
  uVar12 = (ulong)param_5;
  local_38 = __stack_chk_guard;
  local_490 = 0;
  iVar6 = ipmi_acquire_kid(param_2,0x8004,&local_490,0x3ffffff);
  if (iVar6 == 0) {
    FUN_ffffffff80b67ac0(param_12,*(undefined8 *)(local_490 + 0x18),0x20);
    LOCK();
    *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
    UNLOCK();
    FUN_ffffffff80e78f30(*(undefined8 *)(local_490 + 0x28),0,0,0);
    lVar19 = *(long *)(*(long *)(local_490 + 0x28) + 0x460);
    if (lVar19 == 0) {
      uVar8 = 0xffffffff;
    }
    else {
      uVar8 = *(undefined4 *)(lVar19 + 8);
    }
    *param_11 = uVar8;
    lVar19 = *(long *)(local_490 + 0x28);
    uVar8 = *(undefined4 *)(local_490 + 0x10);
    uVar1 = *(undefined4 *)(lVar19 + 0x3c);
    uVar2 = *(undefined4 *)(lVar19 + 0x38);
    uVar16 = *(undefined8 *)(lVar19 + 0x468);
    uVar3 = *(undefined4 *)(lVar19 + 0x470);
    *(undefined4 *)param_10 = uVar2;
    local_4e8 = (ulong)param_4;
    FUN_ffffffff80e2b5f0
              (param_1,0xa708,uVar2,param_2,*param_11,param_3,param_9,CONCAT44(param_5,param_4),
               param_12);
    iVar6 = FUN_ffffffff80d2f940();
    pcVar4 = DAT_ffffffff83e369a0;
    if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff82ac5c60,DAT_ffffffff83e369a0);
      }
      (*pcVar4)(8,2,0xa708,*param_12,param_12[1],param_12[2],param_12[3],
                (ulong)*param_10 | CONCAT44(*param_11,param_2 << 0x10) & 0xffffffffffff,
                CONCAT44(param_9,param_3),CONCAT44(param_5,param_4),uVar16);
    }
    uVar9 = 0;
    lVar19 = *(long *)(local_490 + 0x28);
    lVar14 = *(long *)(lVar19 + 0x40);
    if (param_4 == 0) {
      lVar18 = 0;
    }
    else {
      lVar18 = 0;
      do {
        uVar13 = *(ulong *)(param_6 + 8 + (long)(int)uVar9 * 0x10);
        if (*(ulong *)(lVar19 + 0x60) < uVar13) {
          param_14[4] = 0;
          param_14[5] = 0;
          *(byte *)param_14 = (byte)*param_14 | 0x1c;
          *(ulong *)(param_14 + 2) = uVar13;
          FUN_ffffffff80e798b0(*(undefined8 *)(local_490 + 0x28),0,0);
          LOCK();
          piVar21 = (int *)(*in_GS_OFFSET + 0x5a8);
          iVar6 = *piVar21;
          *piVar21 = *piVar21 + -1;
          UNLOCK();
          goto joined_r0xffffffff80cb008d;
        }
        lVar18 = lVar18 + uVar13;
        uVar9 = uVar9 + 1;
      } while (param_4 != uVar9);
    }
    uVar9 = 0;
    if (param_5 != 0) {
      lVar17 = 0;
LAB_ffffffff80cb0030:
      uVar13 = *(ulong *)(param_7 + 8 + (long)(int)uVar9 * 0x18);
      if (uVar13 <= *(ulong *)(lVar19 + 0x68)) goto code_r0xffffffff80cb0045;
      param_14[4] = 0;
      param_14[5] = 0;
      *(byte *)param_14 = (byte)*param_14 | 0x1d;
      *(ulong *)(param_14 + 2) = uVar13;
      FUN_ffffffff80e798b0(*(undefined8 *)(local_490 + 0x28),0,0);
      LOCK();
      piVar21 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar6 = *piVar21;
      *piVar21 = *piVar21 + -1;
      UNLOCK();
joined_r0xffffffff80cb008d:
      if (iVar6 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
      }
      ipmi_release_kid(param_2,0x8004,0);
      iVar6 = 0x16;
      goto LAB_ffffffff80cb00b0;
    }
    lVar17 = 0;
LAB_ffffffff80cb01c1:
    uVar13 = lVar18 + local_4e8 * 4;
    if (*(ulong *)(lVar19 + 0x60) < uVar13) {
      param_14[4] = 0;
      param_14[5] = 0;
      *(byte *)param_14 = (byte)*param_14 | 0x15;
      *(ulong *)(param_14 + 2) = uVar13;
      bVar5 = false;
      iVar6 = 0x16;
    }
    else {
      uVar20 = lVar17 + uVar12 * 4;
      if (*(ulong *)(lVar19 + 0x68) < uVar20) {
        param_14[4] = 0;
        param_14[5] = 0;
        *(byte *)param_14 = (byte)*param_14 | 0x16;
        iVar6 = 0x16;
        *(ulong *)(param_14 + 2) = uVar20;
      }
      else {
        uVar9 = *(uint *)(lVar19 + 0x20);
        if ((uVar9 & 0xffff0004) == 0x4020004) {
          iVar6 = FUN_ffffffff80cb2330(local_490,param_8);
          if (iVar6 != 0) goto LAB_ffffffff80cb00b0;
          bVar5 = true;
          iVar6 = 0;
          *(int *)((long)param_15 + 0x24) = *param_8 + 0x110;
          *(undefined4 *)((long)param_15 + 0x2c) = *(undefined4 *)param_10;
          *(byte *)(param_15 + 4) = *(byte *)(param_15 + 4) | 1;
          *(undefined4 *)(param_15 + 5) = param_3;
          *param_15 = 0;
          param_15[1] = *(undefined8 *)(*(long *)(local_490 + 0x28) + 0x440);
          **(undefined8 **)(*(long *)(local_490 + 0x28) + 0x440) = param_15;
          *(undefined8 **)(*(long *)(local_490 + 0x28) + 0x440) = param_15;
          goto LAB_ffffffff80cb0349;
        }
        param_14[4] = 0;
        param_14[5] = 0;
        *(byte *)param_14 = (byte)*param_14 | 0x17;
        *(ulong *)(param_14 + 2) = (ulong)uVar9;
        iVar6 = 3;
      }
      bVar5 = false;
    }
LAB_ffffffff80cb0349:
    FUN_ffffffff80e798b0(*(undefined8 *)(local_490 + 0x28),0,0);
    LOCK();
    piVar21 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar11 = *piVar21;
    *piVar21 = *piVar21 + -1;
    UNLOCK();
    if (iVar11 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    ipmi_release_kid(param_2,0x8004,0);
    if (bVar5) {
      uVar9 = (uint)(param_9 == 0) << 4;
      local_60 = uVar9 | 0x41;
      local_5c = *param_11;
      local_50 = *param_8;
      if (param_5 == 0) {
        local_68 = uVar13 + 0x18;
        lVar19 = 0;
      }
      else {
        local_68 = lVar18 + 0x1c + ((param_5 - 1) + local_4e8) * 4;
        lVar19 = 0;
        uVar10 = 0;
        do {
          lVar18 = (long)(int)uVar10;
          uVar10 = uVar10 + 1;
          lVar19 = lVar19 + *(long *)(param_7 + 8 + lVar18 * 0x18);
        } while (param_5 != uVar10);
      }
      uVar13 = local_68 + lVar19;
      local_4c = param_3;
      if (lVar14 + 0x100U < uVar13) {
        printf("[IPMIMGR](%d):ERROR: ",0x24e);
        printf("[0x%08X:%s][0x%08X:%s][0x%04X:%s][0x%08X] \"tempWorkingMemory\" shortage. maxInDataSize(%zu) + 256 < payloadSize(%zu)  totalOutParamSize(%zu)\n"
               ,*(undefined4 *)(*(long *)(param_1 + 8) + 0xbc),*(long *)(param_1 + 8) + 0x5e4,
               *(undefined4 *)(param_1 + 0x9c),param_1 + 0x294,param_2,param_12,param_3,lVar14,
               local_68,lVar19);
        param_14[4] = 0xa002031f;
        param_14[5] = 0;
        *(byte *)param_14 = (byte)*param_14 | 0x18;
        iVar6 = 0xc;
        *(long *)(param_14 + 2) = lVar19;
        goto LAB_ffffffff80cb00b0;
      }
      local_60 = uVar9 | 0x8041;
      uVar22 = 0;
      while( true ) {
        lVar14 = uVar13 + 0x30;
        local_68 = uVar13;
        iVar6 = FUN_ffffffff805a85d0(uVar3,lVar14,0,&local_498,&local_4a0,param_2,uVar1);
        if (iVar6 != 0xc) break;
        if (-1 < (short)local_60) {
          iVar11 = 0xc;
          uVar22 = 0xa002031f;
          uVar10 = 0x1a;
          goto LAB_ffffffff80cb064b;
        }
        local_60 = local_60 & 0xffff7fff;
        uVar13 = local_68 - lVar19;
      }
      if (iVar6 == 0) {
        FUN_ffffffff805a7d20(local_498,0,&local_68,0x30);
        local_80 = uVar16;
        local_78 = uVar8;
        local_74 = param_3;
        local_70 = param_4;
        local_6c = param_5;
        FUN_ffffffff805a7d20(local_498,0x30,&local_80,0x18);
        if (param_4 == 0) {
          iVar6 = 0x48;
        }
        else {
          iVar6 = 0x48;
          piVar21 = (int *)(param_6 + 8);
          do {
            FUN_ffffffff805a7d20(local_498,iVar6,piVar21,4);
            iVar11 = FUN_ffffffff805a8060
                               (local_498,iVar6 + 4,*(undefined8 *)(piVar21 + -2),
                                *(undefined8 *)piVar21);
            if (iVar11 != 0) {
              iVar6 = FUN_ffffffff805a8fb0(local_4a0,local_498);
              if (iVar6 != 0) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01710(0xffffffff80cb09e3,(long)param_2,(long)iVar6);
                pcVar15 = "sendInvokeSyncMethodCmd(0x%08x) -> cancelSendChannel()=%d";
                uVar16 = 0x28;
                goto LAB_ffffffff80cb0a08;
              }
              lVar14 = *(long *)(piVar21 + -2);
              uVar9 = 0x1b;
              uVar22 = 0xa002031f;
              goto LAB_ffffffff80cb0653;
            }
            iVar6 = iVar6 + 4 + *piVar21;
            piVar21 = piVar21 + 4;
            local_4e8 = local_4e8 - 1;
          } while (local_4e8 != 0);
        }
        if (param_5 != 0) {
          lVar19 = param_7 + 8;
          uVar13 = uVar12;
          do {
            FUN_ffffffff805a7d20(local_498,iVar6,lVar19,4);
            iVar6 = iVar6 + 4;
            lVar19 = lVar19 + 0x18;
            uVar13 = uVar13 - 1;
          } while (uVar13 != 0);
          if ((local_60 & 0x8000) != 0) {
            uVar13 = 0;
            do {
              lVar19 = param_7 + uVar13 * 0x18;
              iVar11 = FUN_ffffffff805a8060
                                 (local_498,iVar6,*(undefined8 *)(param_7 + uVar13 * 0x18),
                                  *(undefined8 *)(param_7 + 8 + uVar13 * 0x18));
              if (iVar11 == 0) {
                iVar6 = iVar6 + *(int *)(lVar19 + 8);
              }
              else {
                uVar20 = *(ulong *)(lVar19 + 8);
                bzero(local_488,0x80);
                for (; uVar20 != 0; uVar20 = uVar20 - uVar23) {
                  uVar23 = 0x80;
                  if (uVar20 < 0x80) {
                    uVar23 = uVar20;
                  }
                  FUN_ffffffff805a7d20(local_498,iVar6,local_488,uVar23);
                  iVar6 = iVar6 + (int)uVar23;
                }
              }
              uVar13 = uVar13 + 1;
            } while (uVar13 != uVar12);
          }
        }
        iVar6 = FUN_ffffffff805a9470(local_4a0);
        if (iVar6 != 0) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a01710(0xffffffff80cb09a8,(long)param_2,(long)iVar6);
          pcVar15 = "sendInvokeSyncMethodCmd(0x%08x) -> endSendChannel()=%d";
          uVar16 = 0x2c;
LAB_ffffffff80cb0a08:
          FUN_ffffffff80ec8050(uVar16,pcVar15,param_2,iVar6);
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        *param_13 = 0;
        FUN_ffffffff80e2b5f0
                  (param_1,0xa709,*(undefined4 *)param_10,param_2,*param_11,param_3,*param_8,0,
                   param_12);
        iVar11 = FUN_ffffffff80d2f940();
        pcVar4 = DAT_ffffffff83e369a0;
        iVar6 = 0;
        if ((iVar11 != 0) && (DAT_ffffffff82ef1010 != 0)) {
          if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                  -(long)DAT_ffffffff83e369a0 << 0x3d)) {
            FUN_ffffffff80658740(&DAT_ffffffff82ac5c80,DAT_ffffffff83e369a0);
          }
          (*pcVar4)(8,2,0xa709,*param_12,param_12[1],param_12[2],param_12[3],
                    (ulong)*param_10 | CONCAT44(*param_11,param_2 << 0x10) & 0xffffffffffff,
                    CONCAT44(*param_8,param_3),0);
          iVar6 = 0;
        }
        goto LAB_ffffffff80cb0196;
      }
      iVar11 = 3;
      uVar9 = 0x19;
      uVar10 = 0x19;
      if (iVar6 == 2) {
LAB_ffffffff80cb064b:
        uVar9 = uVar10;
LAB_ffffffff80cb0653:
        iVar6 = iVar11;
        *(undefined8 *)(param_14 + 4) = uVar22;
        *param_14 = *param_14 | uVar9;
        *(long *)(param_14 + 2) = lVar14;
      }
      else if (iVar6 == 0x55) goto LAB_ffffffff80cb0653;
      iVar11 = ipmi_acquire_kid(param_2,0x8004,&local_490,0x3ffffff);
      if (iVar11 == 0) {
        LOCK();
        *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
        UNLOCK();
        FUN_ffffffff80e78f30(*(undefined8 *)(local_490 + 0x28),0,0,0);
        if ((*(uint *)(*(long *)(local_490 + 0x28) + 0x20) & 0xffff0004) == 0x4020004) {
          FUN_ffffffff80cb29a0(local_490,*param_8);
        }
        if ((*(byte *)(param_15 + 4) & 1) != 0) {
          FUN_ffffffff80e2d1d0();
          FUN_ffffffff8074b3f0(*(long *)(local_490 + 0x28) + 0x438,param_15);
        }
        FUN_ffffffff80e798b0(*(undefined8 *)(local_490 + 0x28),0,0);
        LOCK();
        piVar21 = (int *)(*in_GS_OFFSET + 0x5a8);
        iVar11 = *piVar21;
        *piVar21 = *piVar21 + -1;
        UNLOCK();
        if (iVar11 == -0x7fffffff) {
          FUN_ffffffff808c3e40();
        }
        ipmi_release_kid(param_2,0x8004,0);
      }
    }
    iVar11 = iVar6 + -0x7ffe0000;
    if (iVar6 == 0) {
      iVar11 = 0;
    }
  }
  else {
    param_14[4] = 0xa002031f;
    param_14[5] = 0;
    *(byte *)param_14 = (byte)*param_14 | 0x14;
    param_14[2] = 0;
    param_14[3] = 0;
LAB_ffffffff80cb00b0:
    iVar11 = iVar6 + -0x7ffe0000;
  }
  FUN_ffffffff80e2b5f0
            (param_1,0xa709,*(undefined4 *)param_10,param_2,*param_11,iVar11,*param_14,
             *(undefined8 *)(param_14 + 2),param_12);
  iVar7 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82ac5ca0,DAT_ffffffff83e369a0);
    }
    (*pcVar4)(8,2,0xa709,*param_12,param_12[1],param_12[2],param_12[3],
              (ulong)*param_10 | CONCAT44(*param_11,param_2 << 0x10) & 0xffffffffffff,
              CONCAT44(*param_14,iVar11),*(undefined8 *)(param_14 + 2));
  }
LAB_ffffffff80cb0196:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar6;
code_r0xffffffff80cb0045:
  lVar17 = lVar17 + uVar13;
  uVar9 = uVar9 + 1;
  if (param_5 == uVar9) goto LAB_ffffffff80cb01c1;
  goto LAB_ffffffff80cb0030;
}

