// ipmicmd_80cb1740 @ ffffffff80cb1740  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_80cb1740(long param_1,uint param_2,int *param_3,undefined4 *param_4)

{
  int *piVar1;
  code *pcVar2;
  bool bVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  long lVar11;
  undefined4 *puVar12;
  ulong *puVar13;
  ulong uVar14;
  long lVar15;
  char *pcVar16;
  undefined8 uVar17;
  uint uVar18;
  ulong uVar19;
  long *in_GS_OFFSET;
  uint local_1b8;
  undefined4 local_1b4;
  ulong local_1b0;
  ulong local_1a8;
  long local_1a0;
  ulong local_198;
  uint local_170;
  uint local_16c;
  int local_168;
  int local_164;
  undefined8 local_160;
  undefined8 local_158;
  long local_150;
  undefined1 local_148;
  undefined7 uStack_147;
  undefined8 local_140;
  undefined8 local_138;
  undefined8 local_130;
  undefined1 local_128 [16];
  ulong local_118 [28];
  long local_38;
  
  local_1a0 = 0xa0020320;
  local_38 = __stack_chk_guard;
  local_150 = 0;
  local_148 = 0;
  uVar9 = param_3[1];
  local_1a8 = (ulong)uVar9;
  if (local_1a8 < 0xb) {
    local_1a8 = (ulong)param_3[4];
    if (local_1a8 < 2) {
      uVar17 = *(undefined8 *)(param_3 + 2);
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
      uVar4 = copyin(uVar17,local_128,uVar9 * 0x18);
      if (uVar4 == 0) {
        uVar4 = ipmi_acquire_kid(param_2,0x8002,&local_150,0x3ffffff);
        if (uVar4 != 0) {
          uVar9 = 0x2320003;
          local_1a8 = 0;
          goto LAB_ffffffff80cb1881;
        }
        FUN_ffffffff80b67ac0(&local_148,*(undefined8 *)(local_150 + 0x18),0x20);
        FUN_ffffffff80e78f30(*(undefined8 *)(local_150 + 0x28),0,0,0);
        lVar11 = *(long *)(local_150 + 0x28);
        if (*(long *)(lVar11 + 0x198) == 0) {
          iVar6 = -1;
        }
        else {
          iVar6 = *(int *)(*(long *)(lVar11 + 0x198) + 8);
        }
        local_198 = (ulong)*(uint *)(lVar11 + 0x38);
        uVar4 = 0;
        lVar15 = 0;
        uVar9 = param_3[1];
        if ((ulong)uVar9 != 0) {
          do {
            if (*(ulong *)(lVar11 + 0x68) < local_118[(long)(int)uVar4 * 3]) {
              FUN_ffffffff80e798b0(lVar11,0,0);
              FUN_ffffffff80817330(param_2,0x8002,0);
              local_1a8 = local_118[(long)(int)uVar4 * 3];
              uVar14 = 0x16;
              uVar9 = 0x232000a;
              goto LAB_ffffffff80cb18a0;
            }
            lVar15 = lVar15 + local_118[(long)(int)uVar4 * 3];
            uVar4 = uVar4 + 1;
          } while (uVar9 != uVar4);
        }
        local_1a8 = lVar15 + (ulong)uVar9 * 4;
        if (local_1a8 <= *(ulong *)(lVar11 + 0x68)) {
          uVar4 = *(uint *)(lVar11 + 0x20);
          local_1b8 = 0xffffffff;
          local_1b0 = 0x10;
          if ((uVar4 & 0x20000) == 0) {
            uVar14 = 3;
            local_1a0 = 0;
            bVar3 = false;
            uVar9 = 0x2320004;
          }
          else {
            if ((ulong)*(uint *)(lVar11 + 0x58) != 0) {
              puVar12 = (undefined4 *)(lVar11 + 0x478);
              uVar19 = 0;
              do {
                if (puVar12[1] == *(int *)(param_1 + 0x9c)) {
                  if (uVar19 != 0x10) {
                    local_1b4 = *puVar12;
                    bVar3 = true;
                    local_1a0 = 0;
                    uVar14 = 0;
                    local_1b8 = puVar12[4];
                    uVar9 = 0x2320000;
                    uVar4 = 0;
                    local_1b0 = uVar19;
                    goto LAB_ffffffff80cb1d3d;
                  }
                  break;
                }
                uVar19 = uVar19 + 1;
                puVar12 = puVar12 + 6;
              } while (*(uint *)(lVar11 + 0x58) != uVar19);
            }
            bVar3 = false;
            printf("[IPMIMGR](%d):ERROR: ",0x5f5);
            printf("[0x%08x] syscallSendInvokeSyncMethodRes(0x%08x:%s), channel not found.\n",
                   *(undefined4 *)(param_1 + 0x9c),param_2,*(undefined8 *)(local_150 + 0x18));
            uVar4 = *(uint *)(param_1 + 0x9c);
            uVar14 = 0x16;
            lVar11 = *(long *)(local_150 + 0x28);
            uVar9 = 0x2320005;
            local_1a0 = 0xa0020320;
          }
LAB_ffffffff80cb1d3d:
          FUN_ffffffff80e798b0(lVar11,0,0);
          FUN_ffffffff80817330(param_2,0x8002,0);
          if (bVar3) {
            FUN_ffffffff80e2b5f0
                      (param_1,0xc704,local_198,iVar6,param_2,local_1b8,local_1b0,(long)*param_3,
                       &local_148);
            iVar7 = FUN_ffffffff80d2f940();
            pcVar2 = DAT_ffffffff83e369a0;
            if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
              if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                      -(long)DAT_ffffffff83e369a0 << 0x3d)) {
                FUN_ffffffff80658740(&DAT_ffffffff82ac5c00,DAT_ffffffff83e369a0);
              }
              (*pcVar2)(8,2,0xc704,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
                        local_198 & 0xffff | (ulong)(param_2 & 0xffff) << 0x20 |
                        (ulong)(uint)(iVar6 << 0x10),(ulong)local_1b8 | local_1b0 << 0x20,
                        (long)*param_3);
            }
            if ((ulong)(uint)param_3[1] == 0) {
              uVar18 = 0x10;
            }
            else {
              uVar18 = 0x10;
              lVar11 = 0;
              do {
                piVar1 = (int *)((long)local_118 + lVar11);
                lVar11 = lVar11 + 0x18;
                uVar18 = uVar18 + 4 + *piVar1;
              } while ((ulong)(uint)param_3[1] * 0x18 != lVar11);
            }
            local_1a8 = (ulong)uVar18;
            uVar8 = FUN_ffffffff805a85d0
                              (local_1b4,local_1a8,0,&local_158,&local_160,param_2,0x3ffffff);
            if (uVar8 != 0) {
              uVar14 = (ulong)uVar8;
              if (uVar8 == 0xc) {
                uVar14 = 0xc;
                uVar9 = uVar9 | 6;
                goto LAB_ffffffff80cb18a0;
              }
              local_1a0 = 0;
              uVar9 = 0x2320007;
              goto LAB_ffffffff80cb2028;
            }
            local_170 = (uint)(param_3[4] == 0) << 4 | 0x42;
            local_168 = *param_3;
            local_164 = param_3[1];
            local_16c = uVar18;
            FUN_ffffffff805a7d20(local_158,0,&local_170,0x10);
            if (param_3[1] != 0) {
              iVar7 = 0x10;
              puVar13 = local_118;
              uVar19 = 0;
              do {
                FUN_ffffffff805a7d20(local_158,iVar7,puVar13,4);
                uVar14 = FUN_ffffffff805a8060(local_158,iVar7 + 4,puVar13[-2],*puVar13);
                if ((int)uVar14 != 0) {
                  iVar7 = FUN_ffffffff805a8fb0(local_160,local_158);
                  if (iVar7 == 0) {
                    local_1a8 = puVar13[-2];
                    local_1a0 = 0xa0020320;
                    uVar9 = uVar9 | 8;
                    goto LAB_ffffffff80cb18ac;
                  }
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01710(0xffffffff80cb22f9,(long)(int)param_2,(long)iVar7);
                  pcVar16 = "syscallSendInvokeSyncMethodRes(0x%08x) -> cancelSendChannel()=%d";
                  uVar17 = 0x58;
                  goto LAB_ffffffff80cb231e;
                }
                iVar7 = iVar7 + 4 + (int)*puVar13;
                uVar19 = uVar19 + 1;
                puVar13 = puVar13 + 3;
              } while (uVar19 < (uint)param_3[1]);
            }
            iVar7 = FUN_ffffffff805a9470(local_160);
            local_1a8 = (ulong)uVar4;
            if (iVar7 != 0) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01710(0xffffffff80cb1fda,(long)(int)param_2,(long)iVar7);
              pcVar16 = "syscallSendInvokeSyncMethodRes(0x%08x) -> endSendChannel()=%d";
              uVar17 = 0x5c;
LAB_ffffffff80cb231e:
              FUN_ffffffff80ec8050(uVar17,pcVar16,param_2,iVar7);
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
          }
          else {
            local_1a8 = (ulong)uVar4;
LAB_ffffffff80cb2028:
            if ((int)uVar14 != 0) goto LAB_ffffffff80cb18ac;
          }
          iVar7 = ipmi_acquire_kid(param_2,0x8002,&local_150,0x3ffffff);
          if (iVar7 == 0) {
            iVar7 = 0;
            FUN_ffffffff80e78f30(*(undefined8 *)(local_150 + 0x28),0,0,0);
            lVar11 = *(long *)(local_150 + 0x28);
            if ((*(byte *)(lVar11 + 0x22) & 2) != 0) {
              iVar10 = *(int *)(lVar11 + 0x900);
              if (iVar10 == 0) {
                FUN_ffffffff80e798b0(lVar11,0,0);
                FUN_ffffffff80817330(param_2,0x8002,0);
                uVar14 = 0x16;
                local_1a0 = 0xa0020320;
                local_1a8 = (ulong)*(uint *)(param_1 + 0x9c);
                uVar9 = uVar9 | 9;
                goto LAB_ffffffff80cb18ac;
              }
              local_1b0 = local_1b0 & 0xffffffff;
              if (*(int *)(lVar11 + 0x47c + local_1b0 * 0x18) == *(int *)(param_1 + 0x9c)) {
                *(undefined4 *)(lVar11 + local_1b0 * 0x18 + 0x488) = 0xffffffff;
                *(undefined4 *)(*(long *)(local_150 + 0x28) + 0x47c + local_1b0 * 0x18) = 0xffffffff
                ;
                *(undefined8 *)(*(long *)(local_150 + 0x28) + 0x480 + local_1b0 * 0x18) = 0;
                lVar11 = *(long *)(local_150 + 0x28);
                iVar10 = *(int *)(lVar11 + 0x900);
              }
              *(int *)(lVar11 + 0x900) = iVar10 + -1;
              lVar11 = *(long *)(local_150 + 0x28);
              if ((iVar10 + -1 == 0) && ((*(uint *)(lVar11 + 0x20) & 0x300) != 0)) {
                iVar7 = (*(uint *)(lVar11 + 0x20) >> 5 & 0x10) + 0x50;
              }
            }
            FUN_ffffffff80e798b0(lVar11,0,0);
            FUN_ffffffff80817330(param_2,0x8002,0);
            if (iVar7 != 0) {
              lVar11 = FUN_ffffffff80d917c0();
              *(int *)(lVar11 + 0x10) = iVar7;
              *(uint *)(lVar11 + 0x18) = param_2;
              iVar7 = FUN_ffffffff80d922b0(local_198,lVar11,0x3ffffff);
              if (iVar7 != 0) {
                FUN_ffffffff80d917a0(lVar11);
              }
            }
          }
          bVar3 = true;
          local_1b0 = 0;
          iVar7 = -0x7ffe0000;
          iVar10 = 0;
          *param_4 = 0;
          goto LAB_ffffffff80cb18ca;
        }
        FUN_ffffffff80e798b0(lVar11,0,0);
        FUN_ffffffff80817330(param_2,0x8002,0);
        uVar14 = 0x16;
        uVar9 = 0x232000b;
      }
      else {
        uVar9 = 0x2320002;
        local_1a8 = *(ulong *)(param_3 + 2);
LAB_ffffffff80cb1881:
        uVar14 = (ulong)uVar4;
        iVar6 = -1;
        local_198 = 0xffffffff;
      }
LAB_ffffffff80cb18a0:
      local_1a0 = 0xa0020320;
    }
    else {
      uVar14 = 0x16;
      uVar9 = 0x2320001;
      iVar6 = -1;
      local_198 = 0xffffffff;
    }
  }
  else {
    uVar14 = 0x16;
    uVar9 = 0x2320000;
    iVar6 = -1;
    local_198 = 0xffffffff;
  }
LAB_ffffffff80cb18ac:
  iVar10 = (int)uVar14 + -0x7ffe0000;
  bVar3 = false;
  local_1b0 = uVar14;
  iVar7 = iVar10;
LAB_ffffffff80cb18ca:
  FUN_ffffffff80e2b5f0(param_1,0xc705,local_198,iVar6,param_2,iVar10,uVar9,local_1a8,&local_148);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82ac5c20,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0xc705,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
              local_198 & 0xffff | (ulong)(param_2 & 0xffff) << 0x20 | (ulong)(uint)(iVar6 << 0x10),
              CONCAT44(uVar9,iVar10),local_1a8);
  }
  if (!bVar3) {
    FUN_ffffffff80e2b5f0(param_1,0x470b,local_198,iVar6,param_2,iVar7,uVar9,local_1a8,&local_148);
    iVar10 = FUN_ffffffff80d2f940();
    pcVar2 = DAT_ffffffff83e369a0;
    if ((iVar10 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff82ac5c40,DAT_ffffffff83e369a0);
      }
      (*pcVar2)(8,2,0x470b,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
                local_198 & 0xffff | (ulong)(param_2 & 0xffff) << 0x20 |
                (ulong)(uint)(iVar6 << 0x10),CONCAT44(uVar9,iVar7),local_1a8);
    }
  }
  if ((local_1a0 != 0) &&
     (lVar11 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar11 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar11 + 0x9c),lVar11 + 0x294,local_1a0,uVar9,local_1a8);
    FUN_ffffffff80eccfe0(lVar11,local_1a0);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return local_1b0;
}

