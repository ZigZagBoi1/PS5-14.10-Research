// ipmicmd_804c85d0 @ ffffffff804c85d0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_804c85d0(undefined8 param_1,int param_2,undefined8 *param_3,undefined4 *param_4)

{
  long lVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  code *pcVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  ulong uVar9;
  long lVar10;
  uint uVar11;
  uint uVar12;
  char *pcVar13;
  undefined8 uVar14;
  long lVar15;
  undefined4 uVar16;
  ulong *puVar17;
  ulong uVar18;
  uint uVar19;
  long *in_GS_OFFSET;
  int local_1d0;
  long local_1c8;
  ulong local_1b8;
  int local_19c;
  int local_194;
  undefined8 local_190;
  undefined8 local_188;
  long local_180 [5];
  byte local_158;
  int local_154;
  undefined4 local_150;
  uint local_14c;
  undefined1 local_148;
  undefined7 uStack_147;
  undefined8 local_140;
  undefined8 local_138;
  undefined8 local_130;
  undefined8 local_120;
  undefined4 local_118;
  int local_114;
  undefined4 local_110;
  ulong local_108;
  ulong local_100 [19];
  long local_68;
  uint local_60;
  undefined4 local_5c;
  int local_50;
  undefined4 local_4c;
  int local_48;
  undefined4 local_44;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_180[0] = 0;
  local_194 = -1;
  local_1b8 = 0xa002031f;
  FUN_ffffffff8074b350(local_180 + 1);
  local_148 = 0;
  uVar18 = (ulong)*(uint *)(param_3 + 2);
  if (uVar18 < 0xb) {
    uVar9 = (ulong)*(int *)(param_3 + 5);
    if (uVar9 < 2) {
      iVar8 = 0x16;
      if (param_3[4] == 0) {
        uVar9 = 0;
        uVar11 = 0x2410002;
      }
      else {
        lVar10 = param_3[3];
        if (lVar10 == 0 && uVar18 != 0) {
          uVar11 = 0x2410003;
          uVar9 = uVar18;
        }
        else {
          FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
          iVar6 = copyin(lVar10,&local_108,uVar18 << 4);
          if (iVar6 == 0) {
            iVar6 = ipmi_acquire_kid(param_2,0x8004,local_180,0x3ffffff);
            if (iVar6 != 0) {
              uVar9 = 0;
              uVar16 = 0xffffffff;
              uVar19 = 0xffffffff;
              uVar11 = 0x2410005;
              iVar8 = iVar6;
              goto LAB_ffffffff804c8742;
            }
            FUN_ffffffff80b67ac0(&local_148,*(undefined8 *)(local_180[0] + 0x18),0x20);
            FUN_ffffffff80e2b5f0
                      (param_1,0xa70c,0xffffffff,param_2,0xffffffff,*(undefined4 *)param_3,
                       *(undefined4 *)((long)param_3 + 4),param_3[1],&local_148);
            iVar6 = FUN_ffffffff80d2f940();
            pcVar4 = DAT_ffffffff83e369a0;
            if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
              if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                      -(long)DAT_ffffffff83e369a0 << 0x3d)) {
                FUN_ffffffff80658740(&DAT_ffffffff81cd5a90,DAT_ffffffff83e369a0);
              }
              (*pcVar4)(8,2,0xa70c,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
                        (ulong)(uint)(param_2 << 0x10) + 0xffff0000ffff,*param_3,param_3[1]);
            }
            FUN_ffffffff80e78f30(*(undefined8 *)(local_180[0] + 0x28),0,0,0);
            uVar16 = 0xffffffff;
            lVar10 = *(long *)(local_180[0] + 0x28);
            if (*(long *)(lVar10 + 0x460) != 0) {
              uVar16 = *(undefined4 *)(*(long *)(lVar10 + 0x460) + 8);
            }
            uVar19 = *(uint *)(lVar10 + 0x38);
            uVar2 = *(undefined4 *)(lVar10 + 0x470);
            uVar3 = *(undefined4 *)(lVar10 + 0x3c);
            uVar14 = *(undefined8 *)(lVar10 + 0x468);
            uVar12 = 0;
            lVar15 = 0;
            uVar11 = *(uint *)(param_3 + 2);
            if ((ulong)uVar11 != 0) {
              do {
                uVar9 = local_100[(long)(int)uVar12 * 2];
                if (*(ulong *)(lVar10 + 0x78) < uVar9) {
                  local_1b8 = 0;
                  FUN_ffffffff80e798b0(lVar10,0,0);
                  FUN_ffffffff80817330(param_2,0x8004,0);
                  uVar11 = 0x241000e;
                  goto LAB_ffffffff804c8742;
                }
                lVar15 = lVar15 + uVar9;
                uVar12 = uVar12 + 1;
              } while (uVar11 != uVar12);
            }
            uVar18 = lVar15 + (ulong)uVar11 * 4;
            local_1b8 = 0x10;
            if (*(ulong *)(lVar10 + 0x78) < uVar18) {
              bVar5 = false;
              local_1d0 = -1;
              iVar8 = 0x16;
              uVar11 = 0x2410006;
              uVar9 = uVar18;
LAB_ffffffff804c8d19:
              local_1c8 = 0;
            }
            else {
              uVar9 = (ulong)*(uint *)(lVar10 + 0x20);
              if ((*(uint *)(lVar10 + 0x20) & 0xffff0004) != 0x4020004) {
                bVar5 = false;
                local_1d0 = -1;
                iVar8 = 3;
                uVar11 = 0x2410007;
                goto LAB_ffffffff804c8d19;
              }
              uVar9 = (ulong)*(uint *)((long)param_3 + 4);
              if ((uVar9 == 0xffffffff) || (*(uint *)((long)param_3 + 4) < *(uint *)(lVar10 + 400)))
              {
                local_1b8 = 0x10;
                uVar11 = 0x2410009;
                if ((ulong)*(uint *)(lVar10 + 0x70) != 0) {
                  lVar15 = -0x10;
                  do {
                    if (*(int *)(lVar10 + 0x438 + lVar15 * 4) == -1) {
                      local_194 = *(int *)(lVar10 + 0x448);
                      *(int *)(lVar10 + 0x448) = local_194 + 1;
                      lVar10 = *(long *)(local_180[0] + 0x28);
                      if (*(int *)(lVar10 + 0x448) == 0xffff) {
                        *(undefined4 *)(lVar10 + 0x448) = 0;
                        lVar10 = *(long *)(local_180[0] + 0x28);
                      }
                      iVar8 = 0;
                      *(int *)(lVar10 + 0x438 + lVar15 * 4) = local_194;
                      local_1d0 = local_194;
                      if (lVar15 == 0) goto LAB_ffffffff804c8c92;
                      local_1b8 = lVar15 + 0x10;
                      local_154 = (int)lVar15 + 800;
                      bVar5 = true;
                      uVar9 = 0;
                      local_150 = *(undefined4 *)param_3;
                      local_158 = local_158 | 1;
                      local_180[1] = 0;
                      local_180[2] = *(undefined8 *)(*(long *)(local_180[0] + 0x28) + 0x440);
                      **(long **)(*(long *)(local_180[0] + 0x28) + 0x440) = (long)(local_180 + 1);
                      *(long **)(*(long *)(local_180[0] + 0x28) + 0x440) = local_180 + 1;
                      uVar11 = 0x2410000;
                      local_14c = uVar19;
                      goto LAB_ffffffff804c8d19;
                    }
                    lVar1 = (1 - (ulong)*(uint *)(lVar10 + 0x70)) + lVar15;
                    lVar15 = lVar15 + 1;
                  } while (lVar1 != -0x10);
                }
                local_1d0 = -1;
LAB_ffffffff804c8c92:
                uVar9 = 0;
                local_1c8 = 0;
                bVar5 = false;
                iVar8 = 0x10;
              }
              else {
                bVar5 = false;
                local_1d0 = -1;
                iVar8 = 0x16;
                uVar11 = 0x2410008;
                local_1c8 = 0xa002031f;
              }
            }
            FUN_ffffffff80e798b0(*(undefined8 *)(local_180[0] + 0x28),0,0);
            FUN_ffffffff80817330(param_2,0x8004,0);
            if (bVar5) {
              local_60 = (uint)(*(int *)(param_3 + 5) == 0) << 4 | 0x43;
              local_4c = *(undefined4 *)param_3;
              local_44 = *(undefined4 *)((long)param_3 + 4);
              local_40 = param_3[1];
              local_68 = uVar18 + 0x14;
              local_5c = uVar16;
              local_50 = (int)local_1b8;
              local_48 = local_1d0;
              iVar6 = FUN_ffffffff805a85d0
                                (uVar2,uVar18 + 0x44,0,&local_188,&local_190,param_2,uVar3);
              if (iVar6 == 0) {
                FUN_ffffffff805a7d20(local_188,0,&local_68,0x30);
                local_118 = *(undefined4 *)param_3;
                local_110 = *(undefined4 *)(param_3 + 2);
                local_120 = uVar14;
                local_114 = local_1d0;
                FUN_ffffffff805a7d20(local_188,0x30,&local_120,0x14);
                if (*(int *)(param_3 + 2) != 0) {
                  iVar6 = 0x44;
                  puVar17 = local_100;
                  uVar18 = 0;
                  do {
                    FUN_ffffffff805a7d20(local_188,iVar6,puVar17,4);
                    iVar8 = FUN_ffffffff805a8060(local_188,iVar6 + 4,puVar17[-1],*puVar17);
                    if (iVar8 != 0) {
                      iVar6 = FUN_ffffffff805a8fb0(local_190,local_188);
                      if (iVar6 != 0) {
                        FUN_ffffffff80a01050();
                        FUN_ffffffff80a01710(0xffffffff804c92db,(long)param_2,(long)iVar6);
                        pcVar13 = 
                        "syscallSendInvokeAsyncMethodCmd(0x%08x) -> cancelSendChannel()=%d";
                        uVar14 = 4;
                        goto LAB_ffffffff804c9307;
                      }
                      uVar9 = puVar17[-1];
                      local_1c8 = 0xa002031f;
                      uVar11 = uVar11 | 0xc;
                      goto LAB_ffffffff804c9119;
                    }
                    iVar6 = iVar6 + 4 + (int)*puVar17;
                    uVar18 = uVar18 + 1;
                    puVar17 = puVar17 + 2;
                  } while (uVar18 < *(uint *)(param_3 + 2));
                }
                iVar6 = FUN_ffffffff805a9470(local_190);
                if (iVar6 != 0) {
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01710(0xffffffff804c92b1,(long)param_2,(long)iVar6);
                  pcVar13 = "syscallSendInvokeAsyncMethodCmd(0x%08x) -> endSendChannel()=%d";
                  uVar14 = 8;
LAB_ffffffff804c9307:
                  FUN_ffffffff80ec8050(uVar14,pcVar13,param_2,iVar6);
                    /* WARNING: Does not return */
                  pcVar4 = (code *)invalidInstructionException();
                  (*pcVar4)();
                }
                iVar8 = FUN_ffffffff804c9320(&local_194,param_3[4],4);
                if (iVar8 == 0) {
                  iVar8 = 0;
                }
                else {
                  uVar9 = param_3[4];
                  local_1c8 = 0xa0020320;
                  uVar11 = uVar11 | 0xd;
                }
              }
              else {
                uVar12 = 10;
                local_1c8 = 0xa002031f;
                if (iVar6 != 0xc) {
                  uVar12 = 0xb;
                  local_1c8 = 0;
                }
                uVar11 = uVar12 | uVar11;
                iVar8 = iVar6;
                if (iVar6 == 0x55) {
                  iVar8 = 3;
                }
                if (iVar6 == 2) {
                  iVar8 = 3;
                }
                uVar9 = uVar18 + 0x44;
              }
LAB_ffffffff804c9119:
              if (((int)local_1b8 != 0x10) &&
                 (iVar6 = ipmi_acquire_kid(param_2,0x8004,local_180,0x3ffffff), iVar6 == 0)) {
                FUN_ffffffff80e78f30(*(undefined8 *)(local_180[0] + 0x28),0,0,0);
                if ((iVar8 != 0) &&
                   ((*(uint *)(*(long *)(local_180[0] + 0x28) + 0x20) & 0xffff0004) == 0x4020004)) {
                  *(undefined4 *)
                   (*(long *)(local_180[0] + 0x28) + 0x3f8 + (local_1b8 & 0xffffffff) * 4) =
                       0xffffffff;
                }
                if ((local_158 & 1) != 0) {
                  FUN_ffffffff80e2d1d0(local_180[0],local_180 + 1);
                  FUN_ffffffff8074b3f0(*(long *)(local_180[0] + 0x28) + 0x438,local_180 + 1);
                }
                FUN_ffffffff80e798b0(*(undefined8 *)(local_180[0] + 0x28),0,0);
                FUN_ffffffff80817330(param_2,0x8004,0);
              }
              local_1b8 = local_1c8;
              if (iVar8 == 0) {
                local_19c = -0x7ffe0000;
                iVar8 = 0;
                iVar6 = 0;
                *param_4 = 0;
                bVar5 = true;
                lVar10 = *in_GS_OFFSET;
                goto LAB_ffffffff804c8768;
              }
            }
            else {
              local_1b8 = local_1c8;
            }
            goto LAB_ffffffff804c8742;
          }
          uVar9 = param_3[3];
          uVar11 = 0x2410004;
          iVar8 = iVar6;
        }
      }
      uVar16 = 0xffffffff;
      uVar19 = 0xffffffff;
    }
    else {
      uVar19 = 0xffffffff;
      iVar8 = 0x16;
      uVar16 = 0xffffffff;
      uVar11 = 0x2410001;
    }
  }
  else {
    uVar19 = 0xffffffff;
    uVar16 = 0xffffffff;
    uVar11 = 0x2410000;
    uVar9 = uVar18;
    iVar8 = 0x16;
  }
LAB_ffffffff804c8742:
  lVar10 = *in_GS_OFFSET;
  iVar6 = iVar8 + -0x7ffe0000;
  bVar5 = false;
  local_19c = iVar6;
LAB_ffffffff804c8768:
  FUN_ffffffff80e2b5f0(lVar10,0xa70d,uVar19,param_2,uVar16,iVar6,uVar11,uVar9,&local_148);
  iVar7 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd5ab0,DAT_ffffffff83e369a0);
    }
    (*pcVar4)(8,2,0xa70d,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
              CONCAT44(uVar16,uVar19 & 0xffff | param_2 << 0x10) & 0xffffffffffff,
              CONCAT44(uVar11,iVar6),uVar9);
  }
  if (!bVar5) {
    FUN_ffffffff80e2b5f0(lVar10,0x2714,uVar19,param_2,uVar16,local_19c,uVar11,uVar9,&local_148);
    iVar6 = FUN_ffffffff80d2f940();
    pcVar4 = DAT_ffffffff83e369a0;
    if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff81cd5ad0,DAT_ffffffff83e369a0);
      }
      (*pcVar4)(8,2,0x2714,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
                CONCAT44(uVar16,uVar19 & 0xffff | param_2 << 0x10) & 0xffffffffffff,
                CONCAT44(uVar11,local_19c),uVar9);
    }
  }
  if ((local_1b8 != 0) &&
     (lVar10 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar10 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar10 + 0x9c),lVar10 + 0x294,local_1b8,uVar11,uVar9);
    FUN_ffffffff80eccfe0(lVar10,local_1b8);
  }
  if ((local_158 & 1) != 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00f10(0xffffffff804c9248);
    FUN_ffffffff80ec8050(0xc,"syscallSendInvokeAsyncMethodCmd(), BlockTimeInfo is linked.");
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar8;
}

