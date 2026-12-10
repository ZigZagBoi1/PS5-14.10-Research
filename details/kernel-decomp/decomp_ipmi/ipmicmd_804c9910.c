// ipmicmd_804c9910 @ ffffffff804c9910  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_804c9910(long param_1,uint param_2,uint *param_3,undefined4 *param_4)

{
  int *piVar1;
  code *pcVar2;
  bool bVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined8 *puVar8;
  long lVar9;
  uint uVar10;
  ulong uVar11;
  long lVar12;
  char *pcVar13;
  undefined8 uVar14;
  ulong *puVar15;
  ulong uVar16;
  long lVar17;
  int iVar18;
  long *in_GS_OFFSET;
  undefined8 local_180;
  int local_174;
  undefined4 local_16c;
  long local_168;
  ulong local_160;
  ulong local_150;
  ulong local_148;
  uint local_128;
  undefined4 local_124;
  uint local_120;
  uint local_11c;
  uint local_118;
  uint local_114;
  undefined8 local_110;
  undefined8 local_108;
  long local_100;
  undefined1 local_f8;
  undefined7 uStack_f7;
  undefined8 local_f0;
  undefined8 local_e8;
  undefined8 local_e0;
  ulong local_d8;
  ulong local_d0 [19];
  long local_38;
  
  lVar17 = 0xa0020320;
  local_38 = __stack_chk_guard;
  local_100 = 0;
  local_f8 = 0;
  uVar4 = param_3[3];
  local_150 = (ulong)uVar4;
  if (local_150 < 0xb) {
    local_150 = (ulong)(int)param_3[6];
    if (local_150 < 2) {
      uVar14 = *(undefined8 *)(param_3 + 4);
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
      uVar4 = copyin(uVar14,&local_d8,uVar4 << 4);
      if (uVar4 == 0) {
        uVar4 = ipmi_acquire_kid(param_2,0x8002,&local_100,0x3ffffff);
        if (uVar4 == 0) {
          FUN_ffffffff80b67ac0(&local_f8,*(undefined8 *)(local_100 + 0x18),0x20);
          FUN_ffffffff80e78f30(*(undefined8 *)(local_100 + 0x28),0,0,0);
          lVar9 = *(long *)(local_100 + 0x28);
          if (*(long *)(lVar9 + 0x198) == 0) {
            iVar7 = -1;
          }
          else {
            iVar7 = *(int *)(*(long *)(lVar9 + 0x198) + 8);
          }
          local_148 = (ulong)*(uint *)(lVar9 + 0x38);
          uVar10 = 0;
          lVar12 = 0;
          uVar4 = param_3[3];
          if ((ulong)uVar4 != 0) {
            do {
              if (*(ulong *)(lVar9 + 0x80) < local_d0[(long)(int)uVar10 * 2]) {
                FUN_ffffffff80e798b0(lVar9,0,0);
                FUN_ffffffff80817330(param_2,0x8002,0);
                local_150 = local_d0[(long)(int)uVar10 * 2];
                uVar10 = 0x2420009;
                goto LAB_ffffffff804c9e5b;
              }
              lVar12 = lVar12 + local_d0[(long)(int)uVar10 * 2];
              uVar10 = uVar10 + 1;
            } while (uVar4 != uVar10);
          }
          local_150 = lVar12 + (ulong)uVar4 * 4;
          if (*(ulong *)(lVar9 + 0x80) < local_150) {
            FUN_ffffffff80e798b0(lVar9,0,0);
            FUN_ffffffff80817330(param_2,0x8002,0);
            uVar10 = 0x242000a;
LAB_ffffffff804c9e5b:
            local_160 = 0x16;
          }
          else if ((*(byte *)(lVar9 + 0x22) & 2) == 0) {
            FUN_ffffffff80e798b0(lVar9,0,0);
            FUN_ffffffff80817330(param_2,0x8002,0);
            local_160 = 3;
            uVar10 = 0x2420004;
            local_150 = (ulong)*(uint *)(*(long *)(local_100 + 0x28) + 0x20);
            lVar17 = 0;
          }
          else {
            if ((ulong)*(uint *)(lVar9 + 0x70) != 0) {
              puVar8 = (undefined8 *)(lVar9 + 0x610);
              uVar16 = 0;
              do {
                if (*(uint *)((long)puVar8 + -0x14) == param_3[1]) {
                  if (uVar16 != 0x10) {
                    local_16c = *(undefined4 *)(puVar8 + -3);
                    local_174 = *(int *)((long)puVar8 + -4);
                    local_180 = *puVar8;
                    local_150 = 0;
                    local_168 = 0;
                    local_160 = 0;
                    bVar3 = true;
                    uVar10 = 0x2420000;
                    goto LAB_ffffffff804c9f38;
                  }
                  break;
                }
                uVar16 = uVar16 + 1;
                puVar8 = puVar8 + 5;
              } while (*(uint *)(lVar9 + 0x70) != uVar16);
            }
            bVar3 = false;
            printf("[IPMIMGR](%d):ERROR: ",0x2e1);
            printf("[0x%08x] syscallSendInvokeAsyncMethodRes(0x%08x:%s), channel not found.(ticket=0x%08x)\n"
                   ,*(undefined4 *)(param_1 + 0x9c),param_2,*(undefined8 *)(local_100 + 0x18),
                   param_3[1]);
            local_150 = (ulong)param_3[1];
            uVar16 = 0x10;
            lVar9 = *(long *)(local_100 + 0x28);
            local_160 = 0x16;
            uVar10 = 0x2420005;
            local_168 = 0xa0020320;
LAB_ffffffff804c9f38:
            FUN_ffffffff80e798b0(lVar9,0,0);
            FUN_ffffffff80817330(param_2,0x8002,0);
            FUN_ffffffff80e2b5f0
                      (param_1,0xc708,local_148,iVar7,param_2,*param_3,uVar16,(long)(int)param_3[1],
                       &local_f8);
            iVar6 = FUN_ffffffff80d2f940();
            pcVar2 = DAT_ffffffff83e369a0;
            if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
              if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                      -(long)DAT_ffffffff83e369a0 << 0x3d)) {
                FUN_ffffffff80658740(&DAT_ffffffff81cd5b50,DAT_ffffffff83e369a0);
              }
              (*pcVar2)(8,2,0xc708,CONCAT71(uStack_f7,local_f8),local_f0,local_e8,local_e0,
                        local_148 & 0xffff | (ulong)(param_2 & 0xffff) << 0x20 |
                        (ulong)(uint)(iVar7 << 0x10),(ulong)*param_3 | uVar16 << 0x20,
                        (long)(int)param_3[1]);
            }
            if (bVar3) {
              if ((ulong)param_3[3] == 0) {
                uVar11 = 0x18;
              }
              else {
                uVar11 = 0x18;
                lVar9 = 0;
                do {
                  piVar1 = (int *)((long)local_d0 + lVar9);
                  lVar9 = lVar9 + 0x10;
                  uVar11 = (ulong)(uint)((int)uVar11 + 4 + *piVar1);
                } while ((ulong)param_3[3] * 0x10 != lVar9);
              }
              uVar4 = FUN_ffffffff805a85d0
                                (local_16c,uVar11,0,&local_108,&local_110,param_2,0x3ffffff);
              if (uVar4 == 0) {
                local_128 = (uint)(param_3[6] == 0) << 4 | 0x44;
                local_120 = *param_3;
                local_11c = param_3[1];
                local_118 = param_3[2];
                local_114 = param_3[3];
                local_124 = (int)uVar11;
                FUN_ffffffff805a7d20(local_108,0,&local_128,0x18);
                if (param_3[3] != 0) {
                  iVar6 = 0x18;
                  puVar15 = local_d0;
                  uVar11 = 0;
                  do {
                    FUN_ffffffff805a7d20(local_108,iVar6,puVar15,4);
                    local_160 = FUN_ffffffff805a8060(local_108,iVar6 + 4,puVar15[-1],*puVar15);
                    if ((int)local_160 != 0) {
                      iVar6 = FUN_ffffffff805a8fb0(local_110,local_108);
                      if (iVar6 != 0) {
                        FUN_ffffffff80a01050();
                        FUN_ffffffff80a01710(0xffffffff804ca4cd,(long)(int)param_2,(long)iVar6);
                        pcVar13 = 
                        "syscallSendInvokeAsyncMethodRes(0x%08x) -> cancelSendChannel()=%d";
                        uVar14 = 0x10;
                        goto LAB_ffffffff804ca4f9;
                      }
                      local_150 = puVar15[-1];
                      uVar10 = uVar10 | 8;
                      goto LAB_ffffffff804c9a5c;
                    }
                    iVar6 = iVar6 + 4 + (int)*puVar15;
                    uVar11 = uVar11 + 1;
                    puVar15 = puVar15 + 2;
                  } while (uVar11 < param_3[3]);
                }
                iVar6 = FUN_ffffffff805a9470(local_110);
                if (iVar6 != 0) {
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01710(0xffffffff804ca49f,(long)(int)param_2,(long)iVar6);
                  pcVar13 = "syscallSendInvokeAsyncMethodRes(0x%08x) -> endSendChannel()=%d";
                  uVar14 = 0x14;
LAB_ffffffff804ca4f9:
                  FUN_ffffffff80ec8050(uVar14,pcVar13,param_2,iVar6);
                    /* WARNING: Does not return */
                  pcVar2 = (code *)invalidInstructionException();
                  (*pcVar2)();
                }
                iVar6 = ipmi_acquire_kid(param_2,0x8002,&local_100,0x3ffffff);
                if (iVar6 == 0) {
                  LOCK();
                  *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
                  UNLOCK();
                  FUN_ffffffff80e78f30(*(undefined8 *)(local_100 + 0x28),0,0,0);
                  lVar17 = *(long *)(local_100 + 0x28);
                  if ((*(byte *)(lVar17 + 0x22) & 2) != 0) {
                    if (local_174 != -1) {
                      FUN_ffffffff809d04a0
                                (lVar17,local_174,local_180,param_2,
                                 *(undefined8 *)(local_100 + 0x18));
                      lVar17 = *(long *)(local_100 + 0x28);
                    }
                    uVar16 = uVar16 & 0xffffffff;
                    if (*(uint *)(lVar17 + 0x5fc + uVar16 * 0x28) == param_3[1]) {
                      lVar17 = lVar17 + 0x5f8 + uVar16 * 0x28;
                      if (*(int *)(lVar17 + 0x20) == -1) {
                        *(undefined4 *)(lVar17 + 0x10) = 0xffffffff;
                        lVar17 = uVar16 * 0x28;
                        *(undefined4 *)(*(long *)(local_100 + 0x28) + 0x5fc + lVar17) = 0xffffffff;
                        *(undefined8 *)(*(long *)(local_100 + 0x28) + 0x600 + lVar17) = 0;
                        *(undefined4 *)(*(long *)(local_100 + 0x28) + 0x60c + lVar17) = 0xffffffff;
                        *(undefined8 *)(*(long *)(local_100 + 0x28) + 0x610 + lVar17) = 0;
                      }
                      else {
                        *(undefined4 *)(lVar17 + 0x24) = 1;
                      }
                    }
                  }
                  FUN_ffffffff80e798b0(*(undefined8 *)(local_100 + 0x28),0,0);
                  LOCK();
                  piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
                  iVar6 = *piVar1;
                  *piVar1 = *piVar1 + -1;
                  UNLOCK();
                  if (iVar6 == -0x7fffffff) {
                    FUN_ffffffff808c3e40();
                  }
                  FUN_ffffffff80817330(param_2,0x8002,0);
                }
                *param_4 = 0;
                local_160 = 0;
                bVar3 = true;
                iVar18 = -0x7ffe0000;
                iVar6 = 0;
                lVar9 = *in_GS_OFFSET;
                goto LAB_ffffffff804c9a82;
              }
              local_160 = (ulong)uVar4;
              local_150 = uVar11;
              if (uVar4 == 0xc) {
                local_160 = 0xc;
                uVar10 = uVar10 | 6;
              }
              else {
                uVar10 = 0x2420007;
                lVar17 = 0;
              }
            }
            else {
              lVar17 = local_168;
            }
          }
          goto LAB_ffffffff804c9a5c;
        }
        uVar10 = 0x2420003;
        local_150 = 0;
      }
      else {
        local_150 = *(ulong *)(param_3 + 4);
        uVar10 = 0x2420002;
      }
      local_160 = (ulong)uVar4;
      goto LAB_ffffffff804c9a50;
    }
    local_160 = 0x16;
    uVar10 = 0x2420001;
    iVar7 = -1;
    local_148 = 0xffffffff;
  }
  else {
    local_160 = 0x16;
    uVar10 = 0x2420000;
LAB_ffffffff804c9a50:
    iVar7 = -1;
    local_148 = 0xffffffff;
  }
LAB_ffffffff804c9a5c:
  lVar9 = *in_GS_OFFSET;
  iVar18 = (int)local_160 + -0x7ffe0000;
  bVar3 = false;
  iVar6 = iVar18;
  local_168 = lVar17;
LAB_ffffffff804c9a82:
  FUN_ffffffff80e2b5f0(lVar9,0xc709,local_148,iVar7,param_2,iVar6,uVar10,local_150,&local_f8);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd5b70,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0xc709,CONCAT71(uStack_f7,local_f8),local_f0,local_e8,local_e0,
              local_148 & 0xffff | (ulong)(param_2 & 0xffff) << 0x20 | (ulong)(uint)(iVar7 << 0x10),
              CONCAT44(uVar10,iVar6),local_150);
  }
  if (!bVar3) {
    FUN_ffffffff80e2b5f0(lVar9,0x470d,local_148,iVar7,param_2,iVar18,uVar10,local_150,&local_f8);
    iVar6 = FUN_ffffffff80d2f940();
    pcVar2 = DAT_ffffffff83e369a0;
    if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff81cd5b90,DAT_ffffffff83e369a0);
      }
      (*pcVar2)(8,2,0x470d,CONCAT71(uStack_f7,local_f8),local_f0,local_e8,local_e0,
                local_148 & 0xffff | (ulong)(param_2 & 0xffff) << 0x20 |
                (ulong)(uint)(iVar7 << 0x10),CONCAT44(uVar10,iVar18),local_150);
    }
  }
  if ((local_168 != 0) &&
     (lVar17 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar17 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar17 + 0x9c),lVar17 + 0x294,local_168,uVar10,local_150);
    FUN_ffffffff80eccfe0(lVar17,local_168);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return local_160;
}

