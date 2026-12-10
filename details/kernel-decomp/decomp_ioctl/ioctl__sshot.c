// ioctl__sshot @ ffffffff808929d0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Type propagation algorithm not settling */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: cdevsw */

undefined8
ioctl__sshot(undefined8 param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  undefined4 uVar1;
  code *pcVar2;
  undefined4 uVar3;
  undefined1 uVar4;
  int iVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  long lVar14;
  ulong uVar15;
  ulong uVar16;
  uint uVar17;
  char *pcVar18;
  uint uVar19;
  undefined8 uVar20;
  int iVar21;
  long lVar22;
  long lVar23;
  ulong uVar24;
  uint uVar25;
  long lVar26;
  ulong uVar27;
  bool bVar28;
  bool bVar29;
  uint local_39c;
  long local_390;
  undefined8 local_388;
  undefined8 local_380;
  long local_378;
  ulong local_370;
  undefined8 local_368;
  ulong local_360;
  ulong local_358;
  ulong local_350;
  ulong local_348;
  ulong local_340;
  undefined8 local_338;
  undefined8 local_330;
  undefined1 local_328 [224];
  undefined4 local_248;
  int local_244;
  ulong local_240;
  ulong local_238;
  undefined4 local_230;
  ulong local_228;
  ulong local_220;
  undefined8 local_218;
  undefined8 local_210;
  undefined4 local_208;
  int local_204;
  ulong local_200;
  undefined8 local_1f8;
  undefined4 local_1f0;
  ulong local_1e8;
  ulong local_1e0;
  undefined8 local_1d8;
  undefined8 local_1d0;
  undefined4 local_1c8;
  int local_1c4;
  ulong local_1c0;
  undefined8 local_1b8;
  undefined4 local_1b0;
  ulong local_1a8;
  ulong local_1a0;
  undefined8 local_198;
  undefined8 local_190;
  undefined4 local_188;
  int local_184;
  undefined4 local_180;
  long local_178;
  long local_170;
  undefined4 local_168 [2];
  ulong local_160;
  ulong local_158;
  ulong local_150;
  ulong local_148;
  undefined4 local_140 [2];
  ulong local_138;
  undefined8 local_130;
  ulong local_128;
  ulong local_120;
  undefined4 local_118 [2];
  ulong local_110;
  undefined8 local_108;
  ulong local_100;
  ulong local_f8;
  undefined4 local_f0 [2];
  ulong local_e8;
  ulong local_e0;
  ulong local_d8;
  ulong local_d0;
  undefined8 local_c8 [4];
  undefined8 local_a8 [3];
  int local_8c [3];
  undefined8 local_80;
  uint local_78;
  int aiStack_70 [7];
  uint auStack_54 [7];
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_390 = 0;
  mtx_lock_flags(&DAT_ffffffff83acd008,0,0,0);
  if (param_2 == 0xc4e09d03) {
    if (DAT_ffffffff83acd014 == '\0') {
      pcVar18 = "in Trigger. Not mapped.\n";
      uVar20 = 0x1419;
      goto LAB_ffffffff80892b3b;
    }
LAB_ffffffff80892a78:
    if (DAT_ffffffff83a7bfc4 != 1) {
      DAT_ffffffff83a7bfc4 = 1;
      mtx_unlock_flags(&DAT_ffffffff83acd008,0,0,0);
      iVar5 = FUN_ffffffff806a4c60(&local_390);
      if (iVar5 == 0) {
        if (param_2 == 0xc4e09d03) {
          _DAT_ffffffff83acd0b0 = param_3;
          if (*param_3 < 3) {
            if (2 < param_3[1]) {
              printf("[sshot:%d] error. ",0x598);
              uVar6 = param_3[1];
              goto LAB_ffffffff80892e85;
            }
            if (3 < param_3[2]) {
              printf("[sshot:%d] error. ",0x59f);
              uVar6 = param_3[2];
              goto LAB_ffffffff80892e85;
            }
            uVar1 = *(undefined4 *)(local_390 + 4);
            iVar5 = FUN_ffffffff80894ba0(param_3 + 4);
            if (iVar5 != 0) {
              printf("[sshot:%d] error. ",0x5a7);
              uVar6 = 0xffffffff;
              goto LAB_ffffffff80892e85;
            }
            uVar6 = 0;
            do {
              uVar25 = uVar6;
              uVar6 = uVar25 + 1;
              if (param_3[2] < uVar25) {
                uVar17 = 3;
                param_3[0x112] = uVar6;
                goto LAB_ffffffff8089453d;
              }
              param_3[0x20] = 0;
              param_3[0x21] = 0;
              param_3[0x22] = 0;
              param_3[0x23] = 0;
              param_3[0x28] = 0;
              param_3[0x29] = 0;
              bzero(param_3 + 0x2e,0x120);
              param_3[0x106] = 0;
              param_3[0x107] = 0;
              param_3[0x10c] = 0;
              param_3[0x10d] = 0;
              param_3[0x124] = 0;
              param_3[0x125] = 0;
              param_3[0x12a] = 0;
              param_3[299] = 0;
              param_3[0x24] = 0;
              param_3[0x25] = 0;
              param_3[0x2a] = 0;
              param_3[0x2b] = 0;
              bzero(param_3 + 0x76,0x120);
              param_3[0x108] = 0;
              param_3[0x109] = 0;
              param_3[0x10e] = 0;
              param_3[0x10f] = 0;
              param_3[0x126] = 0;
              param_3[0x127] = 0;
              param_3[300] = 0;
              param_3[0x12d] = 0;
              param_3[0x26] = 0;
              param_3[0x27] = 0;
              param_3[0x2c] = 0;
              param_3[0x2d] = 0;
              bzero(param_3 + 0xbe,0x120);
              param_3[0x10a] = 0;
              param_3[0x10b] = 0;
              param_3[0x110] = 0;
              param_3[0x111] = 0;
              param_3[0x128] = 0;
              param_3[0x129] = 0;
              param_3[0x12e] = 0;
              param_3[0x12f] = 0;
              param_3[0x130] = 0;
              bzero(param_3 + 0x112,0x48);
              FUN_ffffffff80a76f60(&local_80);
              param_3[0x130] = local_78;
              uVar17 = local_78 & 0xfffffffe;
              if (local_78 - 4 < 2) {
                bVar28 = true;
                lVar22 = 0xffffffff;
                lVar23 = 0xffffffff;
                local_8c[0] = 1;
                local_8c[1] = 0xffffffff;
                local_8c[2] = 0xffffffff;
                lVar14 = 1;
              }
              else {
                if (local_78 == 3) {
                  lVar22 = 4;
                  lVar14 = (ulong)(aiStack_70[1] == -1) * 5 + 1;
                  local_8c[0] = (int)lVar14;
                  local_8c[1] = 2;
                  local_8c[2] = 4;
                }
                else {
                  lVar22 = 3;
                  local_8c[0] = 1;
                  local_8c[1] = 2;
                  lVar14 = 1;
                  local_8c[2] = 3;
                }
                local_8c[1] = 2;
                lVar23 = 2;
                bVar28 = false;
              }
              local_a8[2] = 0;
              local_a8[1] = 0;
              local_a8[0] = 0;
              local_c8[2] = 0;
              local_c8[1] = 0;
              local_c8[0] = 0;
              if (aiStack_70[lVar14] == -1) {
                local_a8[0] = 0;
              }
              else {
                iVar5 = FUN_ffffffff80a76eb0(0,aiStack_70[lVar14],&DAT_ffffffff83acedb0);
                if (iVar5 == 0) {
                  local_a8[0] = DAT_ffffffff83acedc0;
                  local_c8[0] = DAT_ffffffff83acedc8;
                }
                else {
                  local_a8[0] = 0;
                  local_c8[0] = 0;
                }
              }
              if (!bVar28) {
                if ((aiStack_70[lVar23] == -1) ||
                   (iVar5 = FUN_ffffffff80a76eb0(0,aiStack_70[lVar23],&DAT_ffffffff83acedb0),
                   iVar5 != 0)) {
                  local_a8[1] = 0;
                  local_c8[1] = 0;
                }
                else {
                  local_a8[1] = DAT_ffffffff83acedc0;
                  local_c8[1] = DAT_ffffffff83acedc8;
                }
                if ((aiStack_70[lVar22] == -1) ||
                   (iVar5 = FUN_ffffffff80a76eb0(0,aiStack_70[lVar22],&DAT_ffffffff83acedb0),
                   iVar5 != 0)) {
                  local_a8[2] = 0;
                  local_c8[2] = 0;
                }
                else {
                  local_a8[2] = DAT_ffffffff83acedc0;
                  local_c8[2] = DAT_ffffffff83acedc8;
                }
              }
              uVar13 = 0;
              lVar14 = 0;
              iVar21 = 0;
              iVar5 = 0;
              local_39c = (uint)(uVar17 == 4) << 0x14 | 0xa000000;
              uVar15 = (ulong)local_39c;
              do {
                DAT_ffffffff83acedd0 = 0;
                FUN_ffffffff806a4090(&local_188,0,0xc0);
                FUN_ffffffff806a4090(&local_248,0,0xc0);
                iVar7 = local_8c[lVar14];
                lVar22 = (long)iVar7;
                local_330 = 0;
                local_338 = 0;
                local_340 = 0;
                local_348 = 0;
                local_350 = 0;
                local_358 = 0;
                local_360 = 0;
                local_368 = 0;
                if (lVar22 < 0) {
LAB_ffffffff8089324f:
                  param_3[(long)iVar21 * 0x48 + 0x6a] = 0xffffffff;
LAB_ffffffff80893265:
                  lVar22 = (long)iVar21;
                  (param_3 + lVar22 * 2 + 0x28)[0] = 0;
                  (param_3 + lVar22 * 2 + 0x28)[1] = 0;
                  (param_3 + lVar22 * 2 + 0x10c)[0] = 0;
                  (param_3 + lVar22 * 2 + 0x10c)[1] = 0;
                  (param_3 + lVar22 * 2 + 0x12a)[0] = 0;
                  (param_3 + lVar22 * 2 + 0x12a)[1] = 0;
                  iVar21 = iVar21 + 1;
                }
                else {
                  iVar11 = aiStack_70[lVar22];
                  if (local_78 == 3) {
                    switch(iVar7) {
                    case 1:
                    case 6:
                      uVar17 = param_3[3];
                      break;
                    case 2:
                      uVar17 = param_3[3] >> 1;
                      break;
                    default:
                      goto switchD_ffffffff8089334f_caseD_3;
                    case 4:
                      uVar17 = param_3[3];
LAB_ffffffff808933ad:
                      uVar17 = uVar17 >> 2;
                    }
joined_r0xffffffff808933b3:
                    if ((uVar17 & 1) != 0) goto LAB_ffffffff808933b5;
switchD_ffffffff8089334f_caseD_3:
                    if (2 < iVar21) goto LAB_ffffffff8089328c;
                    param_3[(long)iVar21 * 0x48 + 0x6a] = 1;
                    goto LAB_ffffffff80893265;
                  }
                  uVar17 = param_3[3];
                  if ((int)lVar14 == 0) goto joined_r0xffffffff808933b3;
                  if ((int)lVar14 == 2) goto LAB_ffffffff808933ad;
                  if ((uVar17 >> 1 & 1) == 0) goto switchD_ffffffff8089334f_caseD_3;
LAB_ffffffff808933b5:
                  if (iVar11 == -1) {
                    if (iVar21 < 3) goto LAB_ffffffff8089324f;
                  }
                  else if (iVar7 != 5) {
                    if (iVar21 < 3) {
                      param_3[(long)iVar21 * 0x48 + 0x6e] = auStack_54[lVar22];
                    }
                    iVar7 = FUN_ffffffff80a76e20(iVar11);
                    if (iVar7 == 0) {
                      if (DAT_ffffffff83acd0b8 != 0) {
                        uVar17 = DAT_ffffffff83acd058;
                        if (DAT_ffffffff83acd058 < 0x8001) {
                          uVar17 = 0;
                        }
                        if (DAT_ffffffff83aced94 <= uVar17) {
                          if (DAT_ffffffff83acd0bc - 1 < 2) {
                            if (iVar21 < 3) {
                              param_3[(long)iVar21 * 0x48 + 0x6a] =
                                   DAT_ffffffff83acd0bc == 1 ^ 0xfffffffd;
                              param_3[(long)iVar21 * 0x48 + 0x2f] = DAT_ffffffff83acd0bc;
                              goto LAB_ffffffff80893265;
                            }
                            goto LAB_ffffffff8089328c;
                          }
                          uVar17 = *param_3;
                          if (uVar17 != 2) {
LAB_ffffffff808934ff:
                            if (uVar17 == 1) {
                              if (0xff < DAT_ffffffff83acd0d8) goto LAB_ffffffff808943a5;
                              FUN_ffffffff80d040b0(0);
                              uVar17 = *param_3;
                            }
                            iVar7 = 0;
                            if (uVar17 == 0) {
                              bVar28 = DAT_ffffffff83acd0d8 - 0x100 < 0xffffff01;
                              iVar7 = 0;
                              if (!bVar28) {
                                iVar7 = DAT_ffffffff83acd0dc;
                              }
                              FUN_ffffffff80d040b0(bVar28 * '\x02');
                            }
                            iVar10 = DAT_ffffffff83acd0dc;
                            uVar17 = DAT_ffffffff83acd0e4;
                            if ((DAT_ffffffff83acd0d8 & 0xfffffeff) != 0) {
                              if (DAT_ffffffff83acd0d8 == 0x11b) {
                                uVar17 = ((uint)(0xbfffffffffffffff < DAT_ffffffff83acd0d0) << 6 |
                                         0xffffff80) &
                                         DAT_ffffffff83acd0e4 + 0x3f +
                                         (uint)(DAT_ffffffff83acd0d0 < 0xc000000000000000) * 0x40;
                              }
                              else {
                                uVar19 = (uint)(DAT_ffffffff83acd0d8 == 2) << 6 | 0x3f;
                                uVar17 = (uint)(DAT_ffffffff83acd0d8 != 2) << 6 | 0xffffff80;
                                if (0xbfffffffffffffff < DAT_ffffffff83acd0d0) {
                                  uVar19 = 0x3f;
                                  uVar17 = 0xffffffc0;
                                }
                                uVar17 = uVar19 + DAT_ffffffff83acd0e4 & uVar17;
                              }
                            }
                            bVar28 = 0xbfffffffffffffff < DAT_ffffffff83acd0d0;
                            iVar8 = FUN_ffffffff805d82e0();
                            if (DAT_ffffffff83acd0c4 == 1) {
                              iVar9 = FUN_ffffffff805d82e0();
                              bVar29 = iVar9 != 0;
                            }
                            else {
                              bVar29 = false;
                            }
                            uVar3 = DAT_ffffffff83acd12c;
                            if ((iVar8 != 0) || (bVar29)) {
                              if (2 < iVar21) goto LAB_ffffffff8089328c;
                              lVar14 = (long)iVar21;
                              param_3[lVar14 * 0x48 + 0x6a] = 0xfffffffb;
                              param_3[lVar14 * 0x48 + 0x2f] = 0;
                              (param_3 + lVar14 * 2 + 0x28)[0] = 0;
                              (param_3 + lVar14 * 2 + 0x28)[1] = 0;
                              (param_3 + lVar14 * 2 + 0x10c)[0] = 0;
                              (param_3 + lVar14 * 2 + 0x10c)[1] = 0;
                              (param_3 + lVar14 * 2 + 0x12a)[0] = 0;
                              (param_3 + lVar14 * 2 + 0x12a)[1] = 0;
                              if (DAT_ffffffff83acedd0 == 0) {
                                DAT_ffffffff83acedd0 = 0x16;
                              }
                              break;
                            }
                            local_248 = 1;
                            local_240 = DAT_ffffffff83acd100;
                            local_238 = (ulong)(uVar17 * (iVar10 << (bVar28 | 2U)));
                            local_228 = DAT_ffffffff83acd100 & 0xffffffffffffe000;
                            local_230 = 0;
                            local_220 = local_238 + 0x1fff +
                                        (ulong)((uint)DAT_ffffffff83acd100 & 0x1fff) & 0x1ffffe000;
                            local_218 = 0;
                            local_210 = 0;
                            if (DAT_ffffffff83aced10 == 1) {
                              local_208 = 1;
                              local_200 = DAT_ffffffff83aced18;
                              local_1e8 = DAT_ffffffff83aced18 & 0xffffffffffffe000;
                              local_1f8 = 0x4000;
                              local_1f0 = 0;
                              local_1e0 = (ulong)(((uint)DAT_ffffffff83aced18 & 0x1fff) + 0x5fff &
                                                 0x6000);
                              local_1d8 = 0;
                              local_1d0 = 0;
                            }
                            if (DAT_ffffffff83aced50 == 1) {
                              local_1c8 = 1;
                              local_1c0 = DAT_ffffffff83aced58;
                              local_1a8 = DAT_ffffffff83aced58 & 0xffffffffffffe000;
                              local_1b8 = 0x4000;
                              local_1b0 = 0;
                              local_1a0 = (ulong)(((uint)DAT_ffffffff83aced58 & 0x1fff) + 0x5fff &
                                                 0x6000);
                              local_198 = 0;
                              local_190 = 0;
                            }
                            if (DAT_ffffffff83acd0c4 == 1) {
                              local_358 = (ulong)DAT_ffffffff83aced98;
                              local_368 = CONCAT44(local_368._4_4_,1);
                              local_360 = DAT_ffffffff83acd120;
                              local_348 = DAT_ffffffff83acd120 & 0xffffffffffffe000;
                              local_350 = local_350 & 0xffffffff00000000;
                              local_340 = local_358 + 0x1fff +
                                          (ulong)((uint)DAT_ffffffff83acd120 & 0x1fff) & 0x1ffffe000
                              ;
                              local_338 = 0;
                              local_330 = 0;
                            }
                            local_188 = 1;
                            local_180 = DAT_ffffffff83acd12c;
                            local_168[0] = 1;
                            local_160 = DAT_ffffffff83acd0f8;
                            local_150 = DAT_ffffffff83acd0f8 & 0xffffffffffffc000;
                            local_148 = local_238 + 0x3fff +
                                        (ulong)((uint)DAT_ffffffff83acd0f8 & 0x3fff) &
                                        0xffffffffffffc000;
                            if (DAT_ffffffff83aced10 == 1) {
                              local_140[0] = 1;
                              local_128 = DAT_ffffffff83aced20 & 0xffffffffffffc000;
                              local_130 = 0x4000;
                              local_120 = (ulong)(((uint)DAT_ffffffff83aced20 & 0x3fff) + 0x7fff &
                                                 0xc000);
                              local_138 = DAT_ffffffff83aced20;
                            }
                            if (DAT_ffffffff83aced50 == 1) {
                              local_118[0] = 1;
                              local_100 = DAT_ffffffff83aced60 & 0xffffffffffffc000;
                              local_108 = 0x4000;
                              local_f8 = (ulong)(((uint)DAT_ffffffff83aced60 & 0x3fff) + 0x7fff &
                                                0xc000);
                              local_110 = DAT_ffffffff83aced60;
                            }
                            if (DAT_ffffffff83acd0c4 == 1) {
                              local_e0 = (ulong)DAT_ffffffff83aced98;
                              local_f0[0] = 1;
                              local_e8 = DAT_ffffffff83acd118;
                              local_d8 = DAT_ffffffff83acd118 & 0xffffffffffffc000;
                              local_d0 = (ulong)((uint)DAT_ffffffff83acd118 & 0x3fff) + 0x3fff +
                                         local_e0 & 0x1ffffc000;
                            }
                            local_158 = local_238;
                            lVar22 = pfind(DAT_ffffffff83acd12c);
                            if (lVar22 == 0) {
                              printf("[sshot:%d] error. ",0xce1);
                              printf(&DAT_ffffffff815b3b3b,uVar3);
LAB_ffffffff80893b48:
                              if (DAT_ffffffff83acedd0 == 0) {
                                DAT_ffffffff83acedd0 = 0xb;
                              }
                            }
                            else {
                              *(int *)(lVar22 + 0x358) = *(int *)(lVar22 + 0x358) + 1;
                              if ((*(byte *)(lVar22 + 0xb3) & 0x10) == 0) {
                                faultin(lVar22);
                              }
                              mtx_unlock_flags(lVar22 + 0x148,0,0,0);
                              lVar23 = *(long *)(lVar22 + 0x200);
                              if (lVar23 == 0) {
                                printf("[sshot:%d] error. ",0xcec);
                                printf(&DAT_ffffffff8156fff9);
                                goto LAB_ffffffff80893b48;
                              }
                              local_184 = 1;
                              local_178 = lVar22;
                              local_170 = lVar23;
                              iVar10 = FUN_ffffffff80895a60(lVar23,local_168,uVar3);
                              if ((((iVar10 == 0) &&
                                   (iVar10 = FUN_ffffffff80895a60(local_170,local_140,local_180),
                                   iVar10 == 0)) &&
                                  (iVar10 = FUN_ffffffff80895a60(local_170,local_118,local_180),
                                  iVar10 == 0)) &&
                                 (iVar10 = FUN_ffffffff80895a60(local_170,local_f0,local_180),
                                 iVar10 == 0)) {
                                iVar10 = FUN_ffffffff80894fc0(&local_248);
                                if ((iVar10 == 0) &&
                                   ((DAT_ffffffff83acd0c4 != 1 ||
                                    (iVar10 = FUN_ffffffff80895130(&local_368), iVar10 == 0)))) {
                                  FUN_ffffffff806a4090(local_328,0,0xd8);
                                  lVar22 = (long)iVar5;
                                  local_370 = 0;
                                  local_378 = 0;
                                  local_380 = 0;
                                  local_388 = 0;
                                  FUN_ffffffff808951c0(param_3,&local_248,lVar22,local_328);
                                  uVar17 = DAT_ffffffff83acd0c4;
                                  if (DAT_ffffffff83acd0c4 == 1) {
                                    local_380 = local_338;
                                    local_378 = (long)(int)local_39c + *(long *)(param_3 + 8);
                                    local_370 = local_358;
                                  }
                                  local_388 = CONCAT44(local_388._4_4_,
                                                       (uint)(DAT_ffffffff83acd0c4 == 1));
                                  uVar19 = *param_3;
                                  uVar12 = FUN_ffffffff808952e0(uVar19);
                                  uVar16 = (ulong)uVar12;
                                  if (uVar19 == 2) {
                                    lVar23 = (uVar16 <<
                                             (0xbfffffffffffffff < DAT_ffffffff83acd0d0 | 2U)) *
                                             (ulong)(((uint)(0xbfffffffffffffff <
                                                            DAT_ffffffff83acd0d0) << 6 | 0xffffff80)
                                                    & DAT_ffffffff83acd0e4 + 0x3f +
                                                      (uint)(DAT_ffffffff83acd0d0 <
                                                            0xc000000000000000) * 0x40);
                                  }
                                  else if (uVar19 == 0) {
                                    lVar23 = DAT_ffffffff83acd0e4 * uVar16 <<
                                             ((ulong)(0xbfffffffffffffff < DAT_ffffffff83acd0d0) | 2
                                             );
                                  }
                                  else {
                                    lVar23 = (uVar16 <<
                                             ((ulong)(0xbfffffffffffffff < DAT_ffffffff83acd0d0) | 2
                                             )) * (ulong)(DAT_ffffffff83acd0e4 + 0x7f & 0xffffff80);
                                  }
                                  if (((uVar15 < (ulong)(lVar23 + lVar22)) ||
                                      ((ulong)DAT_ffffffff83acd058 < (ulong)(lVar23 + lVar22))) ||
                                     ((uVar17 == 1 &&
                                      (0xa200000 < DAT_ffffffff83aced98 + local_39c ||
                                       DAT_ffffffff83acd058 < DAT_ffffffff83aced98 + local_39c)))) {
                                    if (DAT_ffffffff83acedd0 == 0) {
                                      DAT_ffffffff83acedd0 = 8;
                                    }
                                  }
                                  else {
                                    uVar17 = FUN_ffffffff80895340(uVar1,local_328,&local_388,iVar7);
                                    if (uVar17 == 0) {
                                      iVar7 = FUN_ffffffff80895960
                                                        (local_80,iVar11,local_a8[lVar14],
                                                         local_c8[lVar14]);
                                      if (iVar7 == 0) {
                                        if (iVar21 < 3) {
                                          lVar23 = (long)iVar21;
                                          lVar26 = lVar23 * 0x120;
                                          *(ulong *)(param_3 + lVar23 * 0x48 + 0x3a) =
                                               DAT_ffffffff83acd100;
                                          *(ulong *)(param_3 + lVar23 * 0x48 + 0x38) =
                                               DAT_ffffffff83acd0f8;
                                          *(undefined8 *)(param_3 + lVar23 * 0x48 + 0x3e) =
                                               DAT_ffffffff83acd110;
                                          *(undefined8 *)(param_3 + lVar23 * 0x48 + 0x3c) =
                                               DAT_ffffffff83acd108;
                                          *(ulong *)(param_3 + lVar23 * 0x48 + 0x40) =
                                               DAT_ffffffff83acd118;
                                          *(ulong *)(param_3 + lVar23 * 0x48 + 0x42) =
                                               DAT_ffffffff83acd120;
                                          param_3[lVar23 * 0x48 + 0x36] = DAT_ffffffff83acd0e8;
                                          param_3[lVar23 * 0x48 + 0x66] = DAT_ffffffff83aced90;
                                          param_3[lVar23 * 0x48 + 0x45] = DAT_ffffffff83acd140;
                                          param_3[lVar23 * 0x48 + 0x44] = DAT_ffffffff83acd144;
                                          *(undefined1 *)(param_3 + lVar23 * 0x48 + 0x37) =
                                               DAT_ffffffff83acd0f0;
                                          *(undefined1 *)((long)param_3 + lVar26 + 0xdd) =
                                               DAT_ffffffff83acd0f1;
                                          *(undefined1 *)((long)param_3 + lVar26 + 0xde) =
                                               DAT_ffffffff83acd0f2;
                                          *(undefined1 *)((long)param_3 + lVar26 + 0xdf) =
                                               DAT_ffffffff83acd0f3;
                                          param_3[lVar23 * 0x48 + 0x35] = DAT_ffffffff83acd0e4;
                                          uVar17 = FUN_ffffffff808952e0(*param_3);
                                          param_3[lVar23 * 0x48 + 0x33] = uVar17;
                                          param_3[lVar23 * 0x48 + 0x2f] = DAT_ffffffff83acd0bc;
                                          *(ulong *)(param_3 + lVar23 * 0x48 + 0x30) =
                                               DAT_ffffffff83acd0d0;
                                          param_3[lVar23 * 0x48 + 0x32] = DAT_ffffffff83acd0d8;
                                          param_3[lVar23 * 0x48 + 0x34] = DAT_ffffffff83acd0e0;
                                          param_3[lVar23 * 0x48 + 0x67] = DAT_ffffffff83aced9c;
                                          param_3[lVar23 * 0x48 + 0x68] = DAT_ffffffff83acd0c4;
                                          param_3[lVar23 * 0x48 + 0x69] = DAT_ffffffff83acd0c8;
                                          uVar17 = DAT_ffffffff83aceda0;
                                          if ((int)DAT_ffffffff83aceda0 < 0x48) {
                                            switch(DAT_ffffffff83aceda0) {
                                            case 0:
                                            case 0x24:
                                              break;
                                            case 1:
                                              uVar17 = 0x48;
                                              break;
                                            case 2:
                                              uVar17 = 0x24;
                                              break;
                                            case 3:
                                              uVar17 = 0x208;
                                              break;
                                            default:
                                              goto switchD_ffffffff80894124_caseD_4;
                                            }
                                          }
                                          else if (((DAT_ffffffff83aceda0 != 0x48) &&
                                                   (DAT_ffffffff83aceda0 != 0x208)) &&
                                                  (DAT_ffffffff83aceda0 != 0x100024)) {
switchD_ffffffff80894124_caseD_4:
                                            printf("[sshot:%d] error. ",0xa97);
                                            printf("Unknown dcc value : 0x%08x\n",
                                                   DAT_ffffffff83aceda0);
                                            uVar17 = 0;
                                          }
                                          param_3[lVar23 * 0x48 + 0x6b] = uVar17;
                                          *(undefined8 *)(param_3 + lVar23 * 0x48 + 0x6c) =
                                               DAT_ffffffff83aceda8;
                                          *(long *)(param_3 + lVar23 * 2 + 0x22) = lVar22;
                                          uVar16 = (ulong)param_3[lVar23 * 0x48 + 0x33];
                                          uVar17 = param_3[lVar23 * 0x48 + 0x35];
                                          if (*param_3 == 2) {
                                            uVar16 = (uVar16 <<
                                                     ((ulong)(0xbfffffffffffffff <
                                                             DAT_ffffffff83acd0d0) | 2)) *
                                                     (ulong)(((uint)(0xbfffffffffffffff <
                                                                    DAT_ffffffff83acd0d0) << 6 |
                                                             0xffffff80) &
                                                            uVar17 + 0x3f +
                                                            (uint)(DAT_ffffffff83acd0d0 <
                                                                  0xc000000000000000) * 0x40);
                                          }
                                          else if (*param_3 == 0) {
                                            uVar16 = uVar17 * uVar16 <<
                                                     (0xbfffffffffffffff < DAT_ffffffff83acd0d0 | 2U
                                                     );
                                          }
                                          else {
                                            uVar16 = (uVar16 <<
                                                     (0xbfffffffffffffff < DAT_ffffffff83acd0d0 | 2U
                                                     )) * (ulong)(uVar17 + 0x7f & 0xffffff80);
                                          }
                                          *(ulong *)(param_3 + lVar23 * 2 + 0x28) =
                                               uVar16 & 0xffffffff;
                                          uVar17 = iVar5 + (int)uVar16;
                                          uVar24 = (ulong)uVar17;
                                          if (uVar24 + 0x1bc4 <= (ulong)DAT_ffffffff83acd058) {
                                            FUN_ffffffff80895a20(DAT_ffffffff83acd048 + uVar24);
                                            (param_3 + lVar23 * 2 + 0x10c)[0] = 0x1bc4;
                                            (param_3 + lVar23 * 2 + 0x10c)[1] = 0;
                                            *(ulong *)(param_3 + lVar23 * 2 + 0x106) = uVar24;
                                          }
                                          if (DAT_ffffffff83acd0c4 == 1) {
                                            *(ulong *)(param_3 + lVar23 * 2 + 0x12a) =
                                                 (ulong)DAT_ffffffff83aced98;
                                            *(long *)(param_3 + lVar23 * 2 + 0x124) =
                                                 (long)(int)local_39c;
                                          }
                                          param_3[lVar23 * 0x48 + 0x6a] = 0;
                                          iVar7 = (uVar17 + 0x1bc3 & 0xfe000000) + 0x2000000;
                                          if ((int)uVar16 == 0) {
                                            iVar7 = iVar5;
                                          }
                                          local_39c = local_39c + 0x80000;
                                          uVar13 = uVar13 + 1;
                                          iVar5 = iVar7;
                                        }
                                        iVar21 = iVar21 + 1;
                                      }
                                      else if (DAT_ffffffff83acedd0 == 0) {
                                        DAT_ffffffff83acedd0 = 7;
                                      }
                                    }
                                    else if ((uVar17 == 3) || (DAT_ffffffff83acedd0 == 0)) {
                                      DAT_ffffffff83acedd0 = uVar17;
                                    }
                                  }
                                }
                                else if (DAT_ffffffff83acedd0 == 0) {
                                  DAT_ffffffff83acedd0 = 0xf;
                                }
                              }
                              else if (DAT_ffffffff83acedd0 == 0) {
                                DAT_ffffffff83acedd0 = 0xd;
                              }
                            }
                            if ((DAT_ffffffff83acd0c4 == 1) && (local_368._4_4_ != 0)) {
                              iVar7 = ref_gbase_unmap_from_vmid0(local_330);
                              if (iVar7 == 0) {
                                local_368 = local_368 & 0xffffffff;
                              }
                              else if (DAT_ffffffff83acedd0 == 0) {
                                DAT_ffffffff83acedd0 = 0x10;
                              }
                            }
                            iVar7 = 0;
                            if (local_244 != 0) {
                              iVar11 = ref_gbase_unmap_from_vmid0(local_210);
                              iVar7 = -1;
                              if (iVar11 == 0) {
                                iVar7 = 0;
                                local_244 = 0;
                              }
                            }
                            if (local_204 == 0) {
LAB_ffffffff80893bf4:
                              iVar11 = iVar7;
                            }
                            else {
                              iVar10 = ref_gbase_unmap_from_vmid0(local_1d0);
                              iVar11 = -1;
                              if (iVar10 == 0) {
                                local_204 = 0;
                                goto LAB_ffffffff80893bf4;
                              }
                            }
                            if (local_1c4 == 0) {
LAB_ffffffff80893c1a:
                              if (iVar11 != 0) goto LAB_ffffffff80893c1f;
                            }
                            else {
                              iVar7 = ref_gbase_unmap_from_vmid0(local_190);
                              if (iVar7 == 0) {
                                local_1c4 = 0;
                                goto LAB_ffffffff80893c1a;
                              }
LAB_ffffffff80893c1f:
                              if (DAT_ffffffff83acedd0 == 0) {
                                DAT_ffffffff83acedd0 = 0x10;
                              }
                            }
                            iVar7 = FUN_ffffffff80895ef0(local_170,local_168,local_180);
                            if (((iVar7 == 0) &&
                                (iVar7 = FUN_ffffffff80895ef0(local_170,local_140,local_180),
                                iVar7 == 0)) &&
                               (iVar7 = FUN_ffffffff80895ef0(local_170,local_118,local_180),
                               iVar7 == 0)) {
                              iVar7 = FUN_ffffffff80895ef0(local_170,local_f0,local_180);
                              if (!(iVar7 == 0 || DAT_ffffffff83acedd0 != 0))
                              goto LAB_ffffffff80893cd2;
LAB_ffffffff80893c95:
                              if (local_184 == 0) {
                                if (DAT_ffffffff83acedd0 == 0) {
                                  DAT_ffffffff83acedd0 = 0xc;
                                }
                                break;
                              }
                            }
                            else {
                              if (DAT_ffffffff83acedd0 != 0) goto LAB_ffffffff80893c95;
LAB_ffffffff80893cd2:
                              DAT_ffffffff83acedd0 = 0xe;
                              if (local_184 == 0) break;
                            }
                            lVar23 = local_178;
                            lVar22 = local_178 + 0x148;
                            mtx_lock_flags(lVar22,0,0,0);
                            iVar7 = *(int *)(lVar23 + 0x358) + -1;
                            *(int *)(lVar23 + 0x358) = iVar7;
                            if ((iVar7 == 0 & *(byte *)(lVar23 + 0xb1) >> 5) == 1) {
                              wakeup(lVar23 + 0x358);
                            }
                            mtx_unlock_flags(lVar22,0,0,0);
                            if (DAT_ffffffff83acedd0 == 0) goto LAB_ffffffff8089328c;
                            break;
                          }
                          if (0xfe < DAT_ffffffff83acd0d8 - 1) {
                            FUN_ffffffff80d040b0(2);
                            uVar17 = *param_3;
                            goto LAB_ffffffff808934ff;
                          }
LAB_ffffffff808943a5:
                          if (DAT_ffffffff83acedd0 == 0) {
                            DAT_ffffffff83acedd0 = 0x13;
                          }
                          break;
                        }
                      }
                    }
                    else {
                      if (iVar7 == 0x23) goto LAB_ffffffff8089435f;
                      printf("[sshot:%d] error. ",0xbbb);
                      printf("%d %d\n",iVar7,iVar11);
                    }
                    if (iVar21 < 3) {
                      param_3[(long)iVar21 * 0x48 + 0x6a] = 0xfffffffe;
                      goto LAB_ffffffff80893265;
                    }
                  }
                }
LAB_ffffffff8089328c:
                lVar14 = lVar14 + 1;
              } while (lVar14 != 3);
              uVar17 = DAT_ffffffff83acedd0;
              param_3[0x21] = uVar13;
              if (uVar17 == 0x18) {
LAB_ffffffff8089435f:
                uVar17 = 7;
                if (uVar6 <= param_3[2]) {
                  pause_sbt("sshoteagain",DAT_ffffffff83b603d0 * 6,0,0x100);
                }
              }
            } while (uVar17 == 7);
            param_3[0x112] = uVar6;
            if (uVar17 == 0) {
              uVar4 = 1;
LAB_ffffffff8089453f:
              FUN_ffffffff80a74df0(uVar4,uVar25);
            }
            else if (uVar17 == 3) {
LAB_ffffffff8089453d:
              uVar4 = 0;
              goto LAB_ffffffff8089453f;
            }
            switch(uVar17) {
            case 0:
              break;
            case 1:
            case 2:
              goto switchD_ffffffff80894569_caseD_1;
            case 3:
              uVar17 = 0x80c30302;
              break;
            case 4:
              printf("[sshot:%d] error. ",0x2fd);
              uVar17 = 4;
              goto LAB_ffffffff80892eb6;
            case 5:
              uVar17 = 0x80c30301;
              break;
            case 6:
              uVar17 = 0x80c30303;
              break;
            default:
              uVar20 = 0x32d;
              goto LAB_ffffffff80892ea5;
            case 8:
              uVar17 = 0x80c30304;
              break;
            case 9:
              uVar17 = 0x80c30201;
              break;
            case 10:
              uVar17 = 0x80c30202;
              break;
            case 0xb:
            case 0xc:
            case 0xd:
            case 0xe:
              uVar17 = 0x80c30501;
              break;
            case 0xf:
            case 0x10:
              printf("[sshot:%d] error. ",0x317);
              printf(&DAT_ffffffff814eb579,uVar17);
              uVar17 = 0x80c30203;
              break;
            case 0x11:
            case 0x12:
              printf("[sshot:%d] error. ",0x31d);
              printf(&DAT_ffffffff814eb579,uVar17);
              uVar17 = 0x80c30401;
              break;
            case 0x13:
              uVar17 = 0x80c30601;
              break;
            case 0x14:
              uVar17 = 0x80c30701;
              break;
            case 0x16:
              uVar17 = 0x80c30801;
              break;
            case 0x17:
              uVar17 = 0x80c30901;
            }
          }
          else {
            printf("[sshot:%d] error. ",0x592);
            uVar6 = *param_3;
LAB_ffffffff80892e85:
            printf(&DAT_ffffffff814eb579,uVar6);
            uVar17 = 2;
switchD_ffffffff80894569_caseD_1:
            uVar20 = 0x2f6;
LAB_ffffffff80892ea5:
            printf("[sshot:%d] error. ",uVar20);
LAB_ffffffff80892eb6:
            printf(&DAT_ffffffff814eb579,uVar17);
            uVar17 = 0x80c30002;
          }
          param_3[0x20] = uVar17;
          uVar20 = 0;
        }
        else if (param_2 == 0xc0709d02) {
          uVar20 = 0;
          uVar6 = FUN_ffffffff808949e0(*(undefined8 *)(param_5 + 8),param_3,0);
          *param_3 = uVar6;
          if (uVar6 == 0) {
            DAT_ffffffff83acd014 = '\0';
          }
        }
        else {
          if (param_2 != 0xc0709d01) {
            uVar20 = 0x14a2;
            goto LAB_ffffffff80892adf;
          }
          lVar14 = *(long *)(param_5 + 8);
          uVar15 = *(ulong *)(param_3 + 2);
          uVar6 = param_3[7];
          uVar16 = (ulong)param_3[6];
          lVar22 = *(long *)(lVar14 + 0x200);
          DAT_ffffffff83acd028 = lVar22;
          DAT_ffffffff83acd030 = uVar15;
          DAT_ffffffff83acd038 = uVar16;
          if ((lVar22 != 0) && (uVar15 != 0)) {
            uVar24 = uVar15 & 0xffffffffffffc000;
            uVar27 = uVar15 + 0x3fff + uVar16 & 0xffffffffffffc000;
            iVar5 = vm_map_wire(lVar22,uVar24,uVar27,0);
            if (iVar5 == 0) {
              if (param_3[6] == 0xa200000) {
                lVar22 = *(long *)(param_3 + 2);
                if (lVar22 == 0x4000000000) {
                  uVar25 = param_3[7];
                  uVar20 = *(undefined8 *)(param_5 + 8);
                  lVar22 = 0;
                  do {
                    iVar5 = FUN_ffffffff80e1ba40(uVar20,lVar22 + 0x4000000000,0x200000,0);
                    if (iVar5 != 0) goto LAB_ffffffff8089447b;
                    lVar22 = lVar22 + 0x200000;
                  } while ((int)lVar22 != 0xa200000);
                  if (*(int *)(*(long *)(param_5 + 8) + 0xbc) == DAT_ffffffff83acd020) {
                    iVar5 = FUN_ffffffff805d3ef0(param_5,0x4000000000,0xa200000);
                    if (iVar5 == 0) {
                      printf("[sshot:%d] error. ",0x542);
                      printf("%p %lx %d\n",param_5,0x4000000000,0xa200000);
                    }
                    else if (uVar25 == 0x200000) {
                      lVar22 = FUN_ffffffff80b809e0(uVar16,uVar6,0);
                      if (lVar22 == 0) {
                        printf("[sshot:%d] error. ",0x368);
                        printf("%lx %d %d\n",0,uVar16,uVar6);
                      }
                      else {
                        uVar20 = 0;
                        iVar5 = FUN_ffffffff80894c80(lVar14,0,uVar15,lVar22,uVar16,param_3[8]);
                        if (iVar5 == 0) {
                          *(long *)(param_3 + 4) = lVar22;
                          memcpy(&DAT_ffffffff83acd040,param_3,0x70);
                          *param_3 = 0;
                          DAT_ffffffff83acd014 = '\x01';
                          goto LAB_ffffffff80892afd;
                        }
                        FUN_ffffffff80b80c80(lVar22);
                      }
                    }
                    else {
                      printf("[sshot:%d] error. ",0x54e);
                      printf(&DAT_ffffffff814eb579,uVar25);
                    }
                  }
                  else {
                    printf("[sshot:%d] error. ",0x536);
                    printf("sshot map and sshot open must be from the same pid. %d %d\n",
                           *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),DAT_ffffffff83acd020);
                  }
                }
                else {
                  printf("[sshot:%d] error. ",0x50b);
                  printf(&DAT_ffffffff815c86c8,lVar22);
                }
              }
LAB_ffffffff8089447b:
              lVar22 = DAT_ffffffff83acd028;
              if (DAT_ffffffff83acd030 == 0) {
                printf("[sshot:%d] error. ",0x10e0);
                printf(&DAT_ffffffff8156fff9);
              }
              else {
                uVar24 = DAT_ffffffff83acd030 & 0xffffffffffffc000;
                uVar27 = DAT_ffffffff83acd030 + 0x3fff + DAT_ffffffff83acd038 & 0xffffffffffffc000;
                iVar5 = vm_map_unwire(DAT_ffffffff83acd028,uVar24,uVar27,0);
                if (iVar5 != 0) {
                  printf("[sshot:%d] error. ",0x10c0);
                  goto LAB_ffffffff80892c8d;
                }
              }
            }
            else {
              printf("[sshot:%d] error. ",0x10b1);
LAB_ffffffff80892c8d:
              printf("%d, %p %lx %lx %d\n",iVar5,lVar22,uVar24,uVar27,0);
            }
          }
          *param_3 = 0x80c30201;
          uVar20 = 0;
        }
      }
      else {
        uVar20 = 0x1456;
LAB_ffffffff80892adf:
        printf("[sshot:%d] error. ",uVar20);
        printf(&DAT_ffffffff815c86c8,param_2);
        uVar20 = 0x16;
      }
LAB_ffffffff80892afd:
      mtx_lock_flags(&DAT_ffffffff83acd008,0,0,0);
      DAT_ffffffff83a7bfc4 = 0;
      mtx_unlock_flags(&DAT_ffffffff83acd008,0,0,0);
      goto LAB_ffffffff80892b91;
    }
    pcVar18 = "already running. Cmd=0x%lx\n";
    uVar20 = 0x142b;
  }
  else {
    if (param_2 == 0xc0709d02) {
      if (DAT_ffffffff83acd014 != '\0') goto LAB_ffffffff80892a78;
      pcVar18 = "in Unmap. Not mapped.\n";
      uVar20 = 0x1411;
    }
    else if (param_2 == 0xc0709d01) {
      if (DAT_ffffffff83acd014 == '\0') goto LAB_ffffffff80892a78;
      pcVar18 = "in Map. Already mapped.\n";
      uVar20 = 0x1409;
    }
    else {
      pcVar18 = "\n";
      uVar20 = 0x141f;
    }
LAB_ffffffff80892b3b:
    printf("[sshot:%d] error. ",uVar20);
    printf(pcVar18);
    pcVar18 = "Cmd=0x%lx\n";
    uVar20 = 0x1425;
  }
  printf("[sshot:%d] error. ",uVar20);
  printf(pcVar18,param_2);
  mtx_unlock_flags(&DAT_ffffffff83acd008,0,0,0);
  uVar20 = 0x16;
LAB_ffffffff80892b91:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar20;
}

