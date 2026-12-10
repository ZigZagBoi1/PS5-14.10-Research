// ipmicmd_804ca510 @ ffffffff804ca510  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_804ca510(long param_1,int param_2,uint *param_3,undefined4 *param_4)

{
  long lVar1;
  long *plVar2;
  undefined4 uVar3;
  code *pcVar4;
  bool bVar5;
  bool bVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  undefined4 uVar10;
  long lVar11;
  uint uVar12;
  undefined4 *puVar13;
  int iVar14;
  long lVar15;
  char *pcVar16;
  undefined8 uVar17;
  ulong uVar18;
  long *in_GS_OFFSET;
  ulong *local_1d0;
  ulong local_1c8;
  undefined4 local_1bc;
  undefined8 local_1b8;
  ulong local_1b0;
  undefined2 local_1a8;
  ulong local_1a0;
  ulong local_198;
  uint local_17c;
  uint local_178 [2];
  uint local_170;
  uint local_16c;
  undefined1 local_168 [4];
  uint local_164;
  undefined8 local_160;
  undefined8 local_158;
  long local_150;
  undefined1 local_148;
  undefined7 uStack_147;
  undefined8 local_140;
  undefined8 local_138;
  undefined8 local_130;
  ulong local_128;
  ulong local_120 [29];
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_150 = 0;
  local_1b8 = 0xa002031f;
  bzero(local_178,0x18);
  bzero(&local_128,0xf0);
  local_148 = 0;
  local_1a0 = (ulong)param_3[4];
  if (local_1a0 < 0xb) {
    if ((ulong)(long)(int)param_3[8] < 2) {
      local_1b0 = 0x16;
      if (*(long *)(param_3 + 2) == 0) {
        uVar7 = 0x2430002;
LAB_ffffffff804ca6da:
        local_1a0 = 0;
        goto LAB_ffffffff804ca6e2;
      }
      if ((local_1a0 != 0) && (*(long *)(param_3 + 6) == 0)) {
        uVar7 = 0x2430003;
        goto LAB_ffffffff804ca5ab;
      }
      if (param_3[1] == 0xffffffff) {
        uVar7 = 0x2430004;
        goto LAB_ffffffff804ca6da;
      }
      uVar17 = *(undefined8 *)(param_3 + 6);
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
      local_1d0 = &local_128;
      uVar7 = copyin(uVar17,local_1d0,local_1a0 * 0x18);
      if (uVar7 != 0) {
        local_1a0 = *(ulong *)(param_3 + 6);
        local_1b0 = (ulong)uVar7;
        uVar7 = 0x2430005;
        goto LAB_ffffffff804ca6e2;
      }
      uVar7 = ipmi_acquire_kid(param_2,0x8004,&local_150,0x3ffffff);
      if (uVar7 != 0) {
        local_1b0 = (ulong)uVar7;
        uVar7 = 0x2430006;
        goto LAB_ffffffff804ca6da;
      }
      FUN_ffffffff80b67ac0(&local_148,*(undefined8 *)(local_150 + 0x18),0x20);
      FUN_ffffffff80e78f30(*(undefined8 *)(local_150 + 0x28),0,0,0);
      lVar11 = *(long *)(local_150 + 0x28);
      if (*(long *)(lVar11 + 0x460) == 0) {
        uVar10 = 0xffffffff;
      }
      else {
        uVar10 = *(undefined4 *)(*(long *)(lVar11 + 0x460) + 8);
      }
      local_198 = (ulong)*(uint *)(lVar11 + 0x38);
      uVar3 = *(undefined4 *)(lVar11 + 0x3c);
      uVar12 = 0;
      lVar15 = 0;
      uVar7 = param_3[4];
      if ((ulong)uVar7 != 0) {
        do {
          if (*(ulong *)(lVar11 + 0x80) < local_120[(long)(int)uVar12 * 3]) {
            local_1b8 = 0;
            FUN_ffffffff80e798b0(lVar11,0,0);
            FUN_ffffffff80817330(param_2,0x8004,0);
            bVar6 = true;
            uVar7 = 0x2430012;
            local_1a0 = local_120[(long)(int)uVar12 * 3];
            goto LAB_ffffffff804ca6e9;
          }
          lVar15 = lVar15 + local_120[(long)(int)uVar12 * 3];
          uVar12 = uVar12 + 1;
        } while (uVar7 != uVar12);
      }
      local_1a0 = lVar15 + (ulong)uVar7 * 4;
      local_1c8 = 0x10;
      if (*(ulong *)(lVar11 + 0x80) < local_1a0) {
        local_1b0 = 0x16;
        uVar7 = 0x2430007;
LAB_ffffffff804cab8d:
        bVar5 = false;
      }
      else {
        local_1a0 = (ulong)*(uint *)(lVar11 + 0x20);
        if ((*(uint *)(lVar11 + 0x20) & 0xffff0004) != 0x4020004) {
          local_1b0 = 3;
          uVar7 = 0x2430008;
          goto LAB_ffffffff804cab8d;
        }
        uVar7 = 0x2430009;
        if ((ulong)*(uint *)(lVar11 + 0x70) != 0) {
          puVar13 = (undefined4 *)(lVar11 + 0x5f8);
          lVar15 = -0x10;
          do {
            if (*(uint *)(lVar11 + 0x438 + lVar15 * 4) == param_3[1]) {
              if (lVar15 != 0) {
                local_1bc = *puVar13;
                bVar5 = true;
                local_1c8 = (ulong)((int)lVar15 + 0x10);
                local_1a0 = 0;
                local_1b0 = 0;
                uVar7 = 0x2430000;
                goto LAB_ffffffff804cab97;
              }
              break;
            }
            lVar1 = (1 - (ulong)*(uint *)(lVar11 + 0x70)) + lVar15;
            puVar13 = puVar13 + 10;
            lVar15 = lVar15 + 1;
          } while (lVar1 != -0x10);
        }
        local_1a0 = 0;
        bVar5 = false;
        local_1b0 = 0x16;
      }
LAB_ffffffff804cab97:
      FUN_ffffffff80e798b0(lVar11,0,0);
      FUN_ffffffff80817330(param_2,0x8004,0);
      bVar6 = true;
      if (bVar5) {
        FUN_ffffffff80e2b5f0
                  (param_1,0xa70e,local_198,param_2,uVar10,*param_3,local_1c8,
                   CONCAT44(param_3[4],param_3[1]),&local_148);
        iVar9 = FUN_ffffffff80d2f940();
        pcVar4 = DAT_ffffffff83e369a0;
        if ((iVar9 != 0) && (DAT_ffffffff82ef1010 != 0)) {
          if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                  -(long)DAT_ffffffff83e369a0 << 0x3d)) {
            FUN_ffffffff80658740(&DAT_ffffffff81cd5bb0,DAT_ffffffff83e369a0);
          }
          local_1a8 = (undefined2)uVar10;
          (*pcVar4)(8,2,0xa70e,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
                    local_198 & 0xffff | (ulong)CONCAT24(local_1a8,param_2 << 0x10),
                    (ulong)*param_3 | local_1c8 << 0x20,CONCAT44(param_3[4],param_3[1]));
        }
        if ((ulong)param_3[4] == 0) {
          uVar18 = 0x18;
        }
        else {
          uVar18 = 0x18;
          lVar11 = 0;
          do {
            plVar2 = (long *)((long)local_120 + lVar11);
            lVar11 = lVar11 + 0x18;
            uVar18 = uVar18 + 4 + *plVar2;
          } while ((ulong)param_3[4] * 0x18 != lVar11);
        }
        uVar12 = FUN_ffffffff805a9ca0(local_1bc,uVar18,&local_158,&local_160,param_2,uVar3);
        if (uVar12 == 0) {
          FUN_ffffffff805a7ec0(local_178,local_158,0,0x18);
          if (((((local_178[0] & 0xffffffef) == 0x44) && (local_170 == *param_3)) &&
              (local_16c == param_3[1])) && (local_164 == param_3[4])) {
            if (local_164 != 0) {
              iVar9 = 0x18;
              uVar18 = 0;
              do {
                iVar14 = FUN_ffffffff805a7ec0(&local_17c,local_158,iVar9,4);
                if (iVar14 != 0) {
                  iVar9 = FUN_ffffffff805a9800(local_160);
                  if (iVar9 == 0) {
                    local_1b8 = 0xa0020320;
                    uVar7 = uVar7 | 0xd;
                    goto LAB_ffffffff804cad64;
                  }
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01710(0xffffffff804cb270,(long)param_2,(long)iVar9);
                  uVar17 = 0x1c;
LAB_ffffffff804cb2f8:
                  pcVar16 = 
                  "syscallReceiveInvokeAsyncMethodRes(0x%08x) -> cancelReceiveChannel()=%d";
                  goto LAB_ffffffff804cb234;
                }
                if (local_1d0[1] < (ulong)local_17c) {
                  iVar9 = FUN_ffffffff805a9800(local_160);
                  if (iVar9 != 0) {
                    FUN_ffffffff80a01050();
                    FUN_ffffffff80a01710(0xffffffff804cb29e,(long)param_2,(long)iVar9);
                    uVar17 = 0x20;
                    goto LAB_ffffffff804cb2f8;
                  }
                  uVar18 = (ulong)local_17c | local_1d0[1] << 0x20;
                  uVar7 = uVar7 | 0xe;
                  goto LAB_ffffffff804cad64;
                }
                uVar12 = FUN_ffffffff805a8070(*local_1d0,local_158,iVar9 + 4);
                if (uVar12 != 0) {
                  iVar9 = FUN_ffffffff805a9800(local_160);
                  if (iVar9 != 0) {
                    FUN_ffffffff80a01050();
                    FUN_ffffffff80a01710(0xffffffff804cb2cc,(long)param_2,(long)iVar9);
                    uVar17 = 0x24;
                    goto LAB_ffffffff804cb2f8;
                  }
                  local_1b0 = 0x59;
                  if (uVar12 != 0xc) {
                    local_1b0 = (ulong)uVar12;
                  }
                  uVar18 = *local_1d0;
                  uVar7 = 0x243000f;
                  goto LAB_ffffffff804cad71;
                }
                uVar18 = uVar18 + 1;
                local_1d0[2] = (ulong)local_17c;
                iVar9 = iVar9 + 4 + local_17c;
                local_1d0 = local_1d0 + 3;
              } while (uVar18 < local_164);
            }
            iVar9 = FUN_ffffffff805a9900(local_160,local_158);
            if (iVar9 != 0) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01710(0xffffffff804cb23d,(long)param_2,(long)iVar9);
              pcVar16 = "syscallReceiveInvokeAsyncMethodRes(0x%08x) -> endReceiveChannel()=%d";
              uVar17 = 0x28;
              goto LAB_ffffffff804cb234;
            }
            local_1b0 = FUN_ffffffff804c9320(local_168,*(undefined8 *)(param_3 + 2),4);
            if ((int)local_1b0 == 0) {
              local_1b0 = FUN_ffffffff804c9320
                                    (&local_128,*(undefined8 *)(param_3 + 6),
                                     (ulong)param_3[4] * 0x18);
              if ((int)local_1b0 == 0) {
                iVar9 = ipmi_acquire_kid(param_2,0x8004,&local_150,0x3ffffff);
                if (iVar9 == 0) {
                  FUN_ffffffff80e78f30(*(undefined8 *)(local_150 + 0x28),0,0,0);
                  lVar11 = *(long *)(local_150 + 0x28);
                  if ((*(uint *)(lVar11 + 0x20) & 0xffff0004) == 0x4020004) {
                    *(undefined4 *)(lVar11 + 0x3f8 + local_1c8 * 4) = 0xffffffff;
                    lVar11 = *(long *)(local_150 + 0x28);
                  }
                  FUN_ffffffff80e798b0(lVar11,0,0);
                  FUN_ffffffff80817330(param_2,0x8004,0);
                }
                local_1b8 = 0;
                iVar14 = -0x7ffe0000;
                local_1b0 = 0;
                bVar5 = true;
                iVar9 = 0;
                *param_4 = 0;
                bVar6 = true;
                goto LAB_ffffffff804ca700;
              }
              uVar18 = *(ulong *)(param_3 + 6);
              uVar7 = uVar7 | 0x11;
            }
            else {
              uVar18 = *(ulong *)(param_3 + 2);
              uVar7 = uVar7 | 0x10;
            }
            goto LAB_ffffffff804cad71;
          }
          bVar6 = false;
          printf("[IPMIMGR](%d):ERROR: ",0x4a1);
          printf("[0x%08x] syscallReceiveInvokeAsyncMethodRes(0x%08x), packetType=0x%08x, (methodId(0x%08x) != pArg->methodId(0x%08x)) || (ticket(0x%08x) != pArg->ticket(0x%08x)) || (numOutData(%d) != pArg->numOutData(%d))\n"
                 ,*(undefined4 *)(param_1 + 0x9c),param_2,local_178[0],local_170,*param_3,local_16c,
                 param_3[1],local_164,param_3[4]);
          iVar9 = FUN_ffffffff805a9800(local_160);
          if (iVar9 != 0) {
            FUN_ffffffff80a01050();
            FUN_ffffffff80a01710(0xffffffff804cb202,(long)param_2,0x59);
            pcVar16 = "syscallReceiveInvokeAsyncMethodRes(0x%08x) -> cancelReceiveChannel()=%d";
            uVar17 = 0x18;
            iVar9 = 0x59;
LAB_ffffffff804cb234:
            FUN_ffffffff80ec8050(uVar17,pcVar16,param_2,iVar9);
                    /* WARNING: Does not return */
            pcVar4 = (code *)invalidInstructionException();
            (*pcVar4)();
          }
          local_1b8 = 0xa0020320;
          local_1b0 = 0x59;
          uVar7 = uVar7 | 0xc;
          local_1a0 = CONCAT44(local_178[0],local_16c);
        }
        else if (uVar12 == 0x59) {
          uVar7 = uVar7 | 10;
LAB_ffffffff804cad64:
          local_1b0 = 0x59;
LAB_ffffffff804cad71:
          bVar6 = false;
          local_1a0 = uVar18;
        }
        else {
          local_1b8 = 0;
          uVar7 = uVar7 | 0xb;
          local_1b0 = 3;
          local_1a0 = uVar18;
          if (uVar12 != 2) {
            local_1b0 = (ulong)uVar12;
          }
        }
      }
      else {
        local_1b8 = 0;
      }
    }
    else {
      local_1b0 = 0x16;
      bVar6 = false;
      uVar7 = 0x2430001;
      uVar10 = 0xffffffff;
      local_198 = 0xffffffff;
      local_1a0 = (long)(int)param_3[8];
    }
  }
  else {
    uVar7 = 0x2430000;
LAB_ffffffff804ca5ab:
    local_1b0 = 0x16;
LAB_ffffffff804ca6e2:
    uVar10 = 0xffffffff;
    bVar6 = false;
    local_198 = 0xffffffff;
  }
LAB_ffffffff804ca6e9:
  iVar14 = (int)local_1b0 + -0x7ffe0000;
  bVar5 = false;
  iVar9 = iVar14;
LAB_ffffffff804ca700:
  FUN_ffffffff80e2b5f0(param_1,0xa70f,local_198,param_2,uVar10,iVar9,uVar7,local_1a0,&local_148);
  iVar8 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  local_1a8 = (undefined2)uVar10;
  if ((iVar8 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd5bd0,DAT_ffffffff83e369a0);
    }
    (*pcVar4)(8,2,0xa70f,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
              (ulong)CONCAT24(local_1a8,(uint)(ushort)local_198 | param_2 << 0x10),
              CONCAT44(uVar7,iVar9),local_1a0);
  }
  if (!bVar5) {
    FUN_ffffffff80e2b5f0(param_1,0x2714,local_198,param_2,uVar10,iVar14,uVar7,local_1a0,&local_148);
    iVar9 = FUN_ffffffff80d2f940();
    pcVar4 = DAT_ffffffff83e369a0;
    if ((iVar9 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff81cd5bf0,DAT_ffffffff83e369a0);
      }
      (*pcVar4)(8,2,0x2714,CONCAT71(uStack_147,local_148),local_140,local_138,local_130,
                (ulong)CONCAT24(local_1a8,(uint)(ushort)local_198 | param_2 << 0x10),
                CONCAT44(uVar7,iVar14),local_1a0);
    }
  }
  if ((!bVar6) && (lVar11 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar11 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar11 + 0x9c),lVar11 + 0x294,local_1b8,uVar7,local_1a0);
    FUN_ffffffff80eccfe0(lVar11,local_1b8);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return local_1b0;
}

