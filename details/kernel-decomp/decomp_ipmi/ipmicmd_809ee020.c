// ipmicmd_809ee020 @ ffffffff809ee020  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_809ee020(long param_1,uint param_2,long *param_3,undefined4 *param_4)

{
  int iVar1;
  undefined4 uVar2;
  long lVar3;
  ulong uVar4;
  ulong uVar5;
  long lVar6;
  undefined8 *puVar7;
  code *pcVar8;
  long lVar9;
  undefined8 uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  long lVar15;
  undefined8 uVar16;
  uint uVar17;
  long lVar18;
  uint uVar19;
  ulong uVar20;
  char *pcVar21;
  undefined8 uVar22;
  long lVar23;
  long lVar24;
  ulong uVar25;
  ulong uVar26;
  long lVar27;
  long *in_GS_OFFSET;
  uint *local_2b0;
  long local_278;
  ulong local_258;
  long local_250;
  uint local_248;
  uint local_244;
  undefined8 local_240;
  ulong local_238;
  undefined8 local_230;
  uint local_224;
  long local_220;
  ulong local_218;
  ulong local_210;
  long local_208;
  undefined8 local_200;
  long local_1f8;
  long local_1f0;
  long local_1e8;
  long local_1e0;
  undefined1 local_1d8;
  undefined7 uStack_1d7;
  undefined8 local_1d0;
  undefined8 local_1c8;
  undefined8 local_1c0;
  long local_1b8;
  undefined8 local_1b0;
  undefined8 local_1a8;
  long local_188;
  long local_180;
  long local_38;
  
  uVar25 = (ulong)param_2;
  local_38 = __stack_chk_guard;
  local_208 = 0;
  local_210 = 0;
  local_218 = 0x2010000;
  uVar20 = param_3[1];
  lVar3 = *param_3;
  uVar4 = param_3[2];
  uVar5 = param_3[3];
  local_224 = 0;
  bzero(&local_248,0x20);
  local_248 = 0xfff;
  local_240 = 0xffffffffffffffff;
  local_244 = param_2;
  iVar11 = FUN_ffffffff80e2e290(uVar25,&local_1d8);
  if (iVar11 != 0) {
    local_1d8 = 0;
  }
  FUN_ffffffff80e2b5f0
            (param_1,0x970a,uVar25,0xffffffff,0xffffffff,(int)param_3[1],0,*param_3,&local_1d8);
  iVar11 = FUN_ffffffff80d2f940();
  pcVar8 = DAT_ffffffff83e369a0;
  if ((iVar11 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e2c0,DAT_ffffffff83e369a0);
    }
    (*pcVar8)(8,2,0x970a,CONCAT71(uStack_1d7,local_1d8),local_1d0,local_1c8,local_1c0,
              (ulong)param_2 | 0xffffffff0000,(int)param_3[1],*param_3);
  }
  if ((lVar3 == 0) || (uVar4 == 0)) {
    local_258 = 0x16;
    uVar20 = 0x2010000;
    local_208 = 0xa0020320;
    local_210 = 0;
  }
  else if (uVar20 == 0) {
    local_258 = 0xc;
    uVar20 = 0x2010001;
    local_208 = 0xa0020320;
    local_218 = CONCAT44(local_218._4_4_,0x2010001);
    local_210 = 0;
  }
  else if (uVar5 == 0) {
    local_2b0 = (uint *)0x0;
LAB_ffffffff809ee29c:
    bzero(&local_248,0x20);
    local_248 = 0xfff;
    local_240 = 0xffffffffffffffff;
    local_244 = param_2;
    local_258 = ipmi_acquire_kid(param_2,0x8001,&local_250,0x3ffffff);
    if ((int)local_258 == 0) {
      do {
        lVar9 = local_250;
        lVar6 = local_250 + 0x28;
        FUN_ffffffff80e78f30(lVar6,0,0,0);
        lVar15 = *(long *)(lVar9 + 0x60);
        if (lVar15 == 0) {
          uVar22 = *(undefined8 *)(lVar9 + 0x98);
          FUN_ffffffff80e798b0(lVar6,0,0);
        }
        else {
          local_258 = 0;
          local_278 = local_208;
          uVar26 = local_210;
          uVar12 = (uint)local_218;
          do {
            FUN_ffffffff80cf7160(&local_188);
            lVar18 = local_180 / 1000 + local_188 * 1000000;
            FUN_ffffffff80e78f30(lVar15,0,0,0);
            lVar6 = *(long *)(lVar15 + 0x460);
            if ((lVar6 != 0) && (*(int *)(lVar6 + 4) == 0)) {
              uVar17 = *(uint *)(lVar15 + 0x58);
              if (uVar17 == 0) {
                uVar13 = 0;
              }
              else {
                iVar11 = *(int *)(param_1 + 0x9c);
                uVar13 = 0;
                uVar19 = 0;
                do {
                  if (*(int *)(lVar15 + 0x47c + (long)(int)uVar19 * 0x18) == iVar11) {
                    lVar27 = lVar15 + 0x478 + (long)(int)uVar19 * 0x18;
                    lVar23 = lVar18 - *(long *)(lVar27 + 8);
                    FUN_ffffffff80e2b5f0
                              (param_1,0x1715,param_2,0xffffffff,*(undefined4 *)(lVar6 + 8),
                               *(undefined4 *)(lVar27 + 0x10),uVar19,lVar23,&local_1d8);
                    iVar11 = FUN_ffffffff80d2f940();
                    pcVar8 = DAT_ffffffff83e369a0;
                    if ((iVar11 != 0) && (DAT_ffffffff82ef1010 != 0)) {
                      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >>
                               3 | -(long)DAT_ffffffff83e369a0 << 0x3d)) {
                        FUN_ffffffff80658740(&DAT_ffffffff8277e320,DAT_ffffffff83e369a0);
                      }
                      (*pcVar8)(8,2,0x1715,CONCAT71(uStack_1d7,local_1d8),local_1d0,local_1c8,
                                local_1c0,
                                (((ulong)*(uint *)(lVar6 + 8) & 0xffff) << 0x20) +
                                (ulong)(param_2 | 0xffff0000),
                                CONCAT44(uVar19,*(undefined4 *)(lVar27 + 0x10)),lVar23);
                    }
                    uVar13 = 0x10;
                    local_278 = 0xa0020320;
                    iVar11 = *(int *)(param_1 + 0x9c);
                    uVar17 = *(uint *)(lVar15 + 0x58);
                    uVar12 = uVar12 | 6;
                    uVar26 = CONCAT44(*(undefined4 *)(lVar27 + 4),iVar11);
                  }
                  uVar19 = uVar19 + 1;
                } while (uVar19 < uVar17);
              }
              uVar17 = *(uint *)(lVar15 + 0x70);
              if (uVar17 != 0) {
                iVar11 = *(int *)(param_1 + 0x9c);
                uVar19 = 0;
                do {
                  lVar27 = (long)(int)uVar19;
                  if (*(int *)(lVar15 + 0x618 + lVar27 * 0x28) == iVar11) {
                    lVar23 = lVar15 + 0x5f8 + lVar27 * 0x28;
                    lVar24 = lVar18 - *(long *)(lVar15 + 0x480 + lVar27 * 0x18);
                    FUN_ffffffff80e2b5f0
                              (param_1,0x1716,param_2,0xffffffff,*(undefined4 *)(lVar6 + 8),
                               *(undefined4 *)(lVar23 + 0x10),lVar27,lVar24,&local_1d8);
                    iVar11 = FUN_ffffffff80d2f940();
                    pcVar8 = DAT_ffffffff83e369a0;
                    if ((iVar11 != 0) && (DAT_ffffffff82ef1010 != 0)) {
                      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >>
                               3 | -(long)DAT_ffffffff83e369a0 << 0x3d)) {
                        FUN_ffffffff80658740(&DAT_ffffffff8277e340,DAT_ffffffff83e369a0);
                      }
                      (*pcVar8)(8,2,0x1716,CONCAT71(uStack_1d7,local_1d8),local_1d0,local_1c8,
                                local_1c0,
                                (((ulong)*(uint *)(lVar6 + 8) & 0xffff) << 0x20) +
                                (ulong)(param_2 | 0xffff0000),
                                CONCAT44(uVar19,*(undefined4 *)(lVar23 + 0x10)),lVar24);
                    }
                    uVar13 = 0x10;
                    local_278 = 0xa0020320;
                    iVar11 = *(int *)(param_1 + 0x9c);
                    uVar17 = *(uint *)(lVar15 + 0x70);
                    uVar12 = uVar12 | 7;
                    uVar26 = CONCAT44(*(undefined4 *)(lVar23 + 0x20),iVar11);
                  }
                  uVar19 = uVar19 + 1;
                } while (uVar19 < uVar17);
              }
              if (uVar13 != 0) {
                local_258 = (ulong)uVar13;
              }
            }
            lVar6 = *(long *)(lVar15 + 0x198);
            if (((lVar6 != 0) && (*(int *)(lVar6 + 4) == 0)) &&
               (*(int *)(lVar15 + 0x4c) == *(int *)(param_1 + 0x9c))) {
              lVar18 = lVar18 - *(long *)(lVar15 + 0x50);
              lVar27 = (ulong)(*(int *)(lVar15 + 0x48) != 1) + 0x1713;
              FUN_ffffffff80e2b5f0
                        (param_1,lVar27,param_2,*(undefined4 *)(lVar6 + 8),0xffffffff,
                         *(int *)(lVar15 + 0x48),0,lVar18,&local_1d8);
              iVar11 = FUN_ffffffff80d2f940();
              pcVar8 = DAT_ffffffff83e369a0;
              if ((iVar11 != 0) && (DAT_ffffffff82ef1010 != 0)) {
                if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                        -(long)DAT_ffffffff83e369a0 << 0x3d)) {
                  FUN_ffffffff80658740(&DAT_ffffffff8277e360,DAT_ffffffff83e369a0);
                }
                (*pcVar8)(8,2,lVar27,CONCAT71(uStack_1d7,local_1d8),local_1d0,local_1c8,local_1c0,
                          (ulong)(uint)(*(int *)(lVar6 + 8) << 0x10) |
                          uVar25 & 0xffff | 0xffff00000000,*(undefined4 *)(lVar15 + 0x48),lVar18);
              }
              uVar12 = uVar12 | 8;
              uVar26 = CONCAT44(*(undefined4 *)(lVar15 + 0x4c),*(undefined4 *)(param_1 + 0x9c));
              printf("[IPMIMGR](%d): ",0x30a);
              printf("[t:0x%08x:%s][cl:0x%08x:%s] OUTSTANDING(type=0x%08x)\n",
                     *(undefined4 *)(param_1 + 0x9c),param_1 + 0x294,*(undefined4 *)(lVar6 + 8),
                     *(undefined8 *)(lVar6 + 0x18),*(undefined4 *)(lVar15 + 0x48));
              local_258 = 0x10;
              local_278 = 0xa0020320;
            }
            FUN_ffffffff80e798b0(lVar15,0,0);
            lVar15 = *(long *)(lVar15 + 0x28);
          } while (lVar15 != 0);
          local_208 = local_278;
          local_218 = CONCAT44(local_218._4_4_,uVar12);
          uVar22 = *(undefined8 *)(lVar9 + 0x98);
          local_210 = uVar26;
          FUN_ffffffff80e798b0(lVar9 + 0x28,0,0);
          if ((int)local_258 != 0) {
            FUN_ffffffff80817330(param_2,0x8001,0);
            goto LAB_ffffffff809ee313;
          }
        }
        if ((uVar20 < *(long *)(local_250 + 0x88) + 0x100U) ||
           (uVar20 < *(long *)(local_250 + 0x80) + 0x100U)) {
          local_208 = 0xa0020320;
          local_218 = local_218 | 9;
          local_210 = uVar20;
          FUN_ffffffff80817330(param_2,0x8001,0);
          local_258 = 0xc;
          goto LAB_ffffffff809ee313;
        }
        if ((local_2b0 == (uint *)0x0) || (local_224 != 0)) {
          local_258 = FUN_ffffffff80d917f0(local_250,local_2b0,&local_220);
        }
        else {
          local_258 = FUN_ffffffff80d92140(local_250,&local_220);
        }
        if ((int)local_258 != 0) {
          local_208 = 0;
          local_218 = local_218 | 10;
          goto LAB_ffffffff809ee308;
        }
        uVar12 = FUN_ffffffff80817330(param_2,0x8001,0);
        lVar6 = local_220;
        if (1 < uVar12) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a00fa0(0xffffffff809ef54e,(long)(int)uVar12);
          pcVar21 = "syscallReceivePacket() -> releaseKid()=%d";
          uVar22 = 4;
          goto LAB_ffffffff809ef572;
        }
        iVar11 = *(int *)(local_220 + 0x10);
        if (iVar11 < 0x30) {
          if (iVar11 != 1) {
            if (iVar11 != 0x10) {
              if (iVar11 != 0x20) goto LAB_ffffffff809ef57b;
              goto LAB_ffffffff809eed3e;
            }
            local_258 = FUN_ffffffff809f14f0
                                  (param_1,local_220,lVar3,uVar20,uVar4,param_2,uVar22,&local_1b8,
                                   &local_248,&local_218);
            goto LAB_ffffffff809eed6c;
          }
          local_1b0 = 0xffffffff000000b0;
          local_1b8 = 0;
          local_1a8 = uVar22;
          FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
          local_258 = copyout(&local_1b8,uVar4,0x18);
          if ((int)local_258 == 0) {
            local_248 = 0x1710;
            local_240 = 0xffffffffffffffff;
            local_238 = 0;
            local_230 = 0;
            FUN_ffffffff80d917a0(lVar6);
            local_258 = 0;
            goto LAB_ffffffff809ee313;
          }
          FUN_ffffffff80d917a0(lVar6);
          local_208 = 0xa0020320;
          local_218 = local_218 | 0x12;
          local_210 = uVar4;
        }
        else {
          if (iVar11 < 0x50) {
            if (iVar11 != 0x30) {
              if (iVar11 == 0x40) {
                iVar11 = *(int *)(local_220 + 0x18);
                iVar1 = *(int *)(local_220 + 0x1c);
                iVar14 = ipmi_acquire_kid(iVar11,0x8004,&local_1f0,0x7ffffff);
                if (iVar14 == 0) {
                  local_200 = 0;
                  bzero(&local_188,0x150);
                  FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
                  iVar14 = FUN_ffffffff809f2120
                                     (param_1,param_2,iVar11,iVar1,lVar3,&local_1f8,&local_200,
                                      &local_188);
                  uVar10 = local_200;
                  if (iVar14 != 0) {
                    lVar15 = FUN_ffffffff805a7cd0(local_200);
                    if (uVar20 < lVar15 - 0x18U) {
                      *(undefined8 *)(local_1f8 + 0x70) = uVar10;
                      *(undefined8 *)(local_1f8 + 0x58) = 0;
                      *(undefined4 *)(local_1f8 + 0x4c) = 0xffffffff;
                      FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
                      FUN_ffffffff80817330(local_1b0._4_4_,0x8004,0);
                      iVar11 = FUN_ffffffff80d922b0(param_2,lVar6,0x3ffffff);
                      if (iVar11 != 0) {
                        FUN_ffffffff80d917a0(lVar6);
                      }
                      local_208 = 0xa0020320;
                      local_218 = local_218 | 0x13;
                      local_258 = 0xc;
                      local_210 = lVar15 - 0x18U;
                    }
                    else {
                      FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
                      uVar16 = FUN_ffffffff805a7cc0(uVar10);
                      FUN_ffffffff805a7ec0(&local_1b8,uVar16,0,0x30);
                      local_1a8 = uVar22;
                      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
                      local_258 = copyout(&local_1b8,uVar4,0x18);
                      if ((int)local_258 == 0) {
                        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
                        local_258 = copyout(&local_188,lVar3,0x150);
                        if ((int)local_258 == 0) {
                          lVar15 = local_1b8 + -0x150;
                          uVar22 = FUN_ffffffff805a7cc0(uVar10);
                          local_258 = FUN_ffffffff805a8070(lVar3 + 0x150,uVar22,0x30,lVar15);
                          if ((int)local_258 == 0) {
                            FUN_ffffffff80e78f30(*(undefined8 *)(local_1f0 + 0x28),0,0,0);
                            FUN_ffffffff80cf7160(&local_1e8);
                            lVar15 = *(long *)(local_1f0 + 0x28);
                            uVar2 = *(undefined4 *)(param_1 + 0x9c);
                            *(uint *)(lVar15 + 0x48) = (uint)local_1b0;
                            *(undefined4 *)(lVar15 + 0x4c) = uVar2;
                            *(long *)(lVar15 + 0x50) = local_1e0 / 1000 + local_1e8 * 1000000;
                            FUN_ffffffff80e798b0(*(undefined8 *)(local_1f0 + 0x28),0,0);
                            FUN_ffffffff80817330(local_1b0._4_4_,0x8004,0);
                            uVar22 = FUN_ffffffff805a7cc0(uVar10);
                            FUN_ffffffff805a7b90(uVar10,uVar22);
                            FUN_ffffffff805a7920(uVar10);
                            uma_zfree(DAT_ffffffff8277e230,uVar10,0);
                            FUN_ffffffff80d917a0(lVar6);
                            local_248 = 0x170b;
                            local_240 = CONCAT44(iVar11,0xffffffff);
                            local_258 = 0;
                            local_238 = (ulong)*(uint *)(local_1f0 + 0x10);
                            local_230 = 0;
                            goto LAB_ffffffff809eed6c;
                          }
                        }
                      }
                      FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
                      for (puVar7 = *(undefined8 **)(DAT_ffffffff8277e218 + 0x38);
                          puVar7 != (undefined8 *)0x0; puVar7 = (undefined8 *)*puVar7) {
                        if ((((*(int *)(puVar7 + 3) == iVar11) &&
                             (*(int *)((long)puVar7 + 0x1c) == iVar1)) &&
                            (*(uint *)(puVar7 + 9) == param_2)) &&
                           (*(int *)((long)puVar7 + 0x4c) == *(int *)(param_1 + 0x9c))) {
                          puVar7[0xe] = uVar10;
                          puVar7[0xb] = 0;
                          *(undefined4 *)((long)puVar7 + 0x4c) = 0xffffffff;
                          FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
                          FUN_ffffffff80817330(iVar11,0x8004,0);
                          iVar11 = FUN_ffffffff80d922b0(param_2,lVar6,0x3ffffff);
                          if (iVar11 != 0) goto LAB_ffffffff809ef121;
                          goto LAB_ffffffff809ef129;
                        }
                      }
                      FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
                      FUN_ffffffff80817330(iVar11,0x8004,0);
LAB_ffffffff809ef121:
                      FUN_ffffffff80d917a0(lVar6);
LAB_ffffffff809ef129:
                      local_208 = 0xa0020320;
                      local_218 = local_218 | 0x14;
                      local_210 = uVar4;
                    }
                    goto LAB_ffffffff809eed73;
                  }
                  FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
                  FUN_ffffffff80817330(iVar11,0x8004,0);
                }
                FUN_ffffffff80d917a0(lVar6);
                local_258 = 0xffffffff;
                goto LAB_ffffffff809eed6c;
              }
              goto LAB_ffffffff809ef57b;
            }
          }
          else if ((iVar11 != 0x50) && (iVar11 != 0x60)) {
LAB_ffffffff809ef57b:
            FUN_ffffffff80a01050();
            FUN_ffffffff80a00fa0(0xffffffff809ef57b,(long)*(int *)(local_220 + 0x10));
            pcVar21 = "unexpected event(0x%08x)";
            uVar22 = 8;
            uVar12 = *(uint *)(local_220 + 0x10);
            goto LAB_ffffffff809ef572;
          }
LAB_ffffffff809eed3e:
          local_258 = FUN_ffffffff809f1910
                                (param_1,local_220,lVar3,uVar4,uVar22,&local_1b8,&local_248,
                                 &local_218);
LAB_ffffffff809eed6c:
        }
LAB_ffffffff809eed73:
        if (-1 < (int)local_258) goto LAB_ffffffff809ee313;
        bzero(&local_248,0x20);
        local_248 = 0xfff;
        local_240 = 0xffffffffffffffff;
        local_244 = param_2;
        local_258 = ipmi_acquire_kid(param_2,0x8001,&local_250);
      } while ((int)local_258 == 0);
      uVar12 = (uint)local_218 | 5;
    }
    else {
      uVar12 = 0x2010005;
    }
    local_208 = 0xa0020320;
    local_218 = CONCAT44(local_218._4_4_,uVar12);
LAB_ffffffff809ee308:
    local_210 = 0;
LAB_ffffffff809ee313:
    if (uVar5 != 0) {
LAB_ffffffff809ee35d:
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar12 = copyout(&local_224,uVar5,4);
      if (uVar12 != 0) {
        uVar20 = (ulong)((uint)local_218 | 0x15);
        local_218 = local_218 | 0x15;
        goto LAB_ffffffff809ee3aa;
      }
    }
    if ((int)local_258 == 0) {
      if (local_248 == 0xfff) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a00fa0(0xffffffff809ef5af,(long)(int)(uint)local_1b0);
        pcVar21 = "unexpected type(0x%08x)";
        uVar22 = 0xc;
        uVar12 = (uint)local_1b0;
LAB_ffffffff809ef572:
        FUN_ffffffff80ec8050(uVar22,pcVar21,uVar12);
                    /* WARNING: Does not return */
        pcVar8 = (code *)invalidInstructionException();
        (*pcVar8)();
      }
      FUN_ffffffff80e2b5f0
                (param_1,local_248 & 0xffff,(ulong)param_2,local_240._4_4_,local_240 & 0xffffffff,
                 local_238 & 0xffffffff,local_238 >> 0x20,local_230,&local_1d8);
      iVar11 = FUN_ffffffff80d2f940();
      pcVar8 = DAT_ffffffff83e369a0;
      if ((iVar11 != 0) && (DAT_ffffffff82ef1010 != 0)) {
        if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                -(long)DAT_ffffffff83e369a0 << 0x3d)) {
          FUN_ffffffff80658740(&DAT_ffffffff8277e2e0,DAT_ffffffff83e369a0);
        }
        (*pcVar8)(8,2,(undefined2)local_248,CONCAT71(uStack_1d7,local_1d8),local_1d0,local_1c8,
                  local_1c0,
                  (ulong)param_2 & 0xffff | (ulong)((uint)local_240 & 0xffff) << 0x20 |
                  (ulong)(uint)(local_240._4_4_ << 0x10),local_238,local_230);
      }
      local_258 = 0;
      *param_4 = 0;
      goto LAB_ffffffff809ee4aa;
    }
    uVar20 = local_218 & 0xffffffff;
  }
  else {
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
    local_2b0 = &local_224;
    uVar12 = copyin(uVar5,local_2b0,4);
    if (uVar12 == 0) {
      if ((ulong)local_224 == 0) goto LAB_ffffffff809ee29c;
      local_258 = 0x16;
      local_208 = 0xa0020320;
      local_218 = CONCAT44(local_218._4_4_,0x2010004);
      local_210 = (ulong)local_224;
      goto LAB_ffffffff809ee35d;
    }
    uVar20 = 0x2010003;
    local_218 = CONCAT44(local_218._4_4_,0x2010003);
LAB_ffffffff809ee3aa:
    local_208 = 0xa0020320;
    local_258 = (ulong)uVar12;
    local_210 = uVar5;
  }
  uVar4 = local_210;
  uVar12 = (int)local_258 + 0x80020000;
  FUN_ffffffff80e2b5f0
            (param_1,0x1712,(ulong)param_2,local_240._4_4_,local_240 & 0xffffffff,uVar12,uVar20,
             local_210,&local_1d8);
  iVar11 = FUN_ffffffff80d2f940();
  pcVar8 = DAT_ffffffff83e369a0;
  if ((iVar11 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e300,DAT_ffffffff83e369a0);
    }
    (*pcVar8)(8,2,0x1712,CONCAT71(uStack_1d7,local_1d8),local_1d0,local_1c8,local_1c0,
              (ulong)param_2 & 0xffff | (ulong)((uint)local_240 & 0xffff) << 0x20 |
              (ulong)(uint)(local_240._4_4_ << 0x10),(ulong)uVar12 | uVar20 << 0x20,uVar4);
  }
LAB_ffffffff809ee4aa:
  lVar3 = local_208;
  if ((local_208 != 0) &&
     (lVar6 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar6 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar6 + 0x9c),lVar6 + 0x294,lVar3,local_218 & 0xffffffff,local_210);
    FUN_ffffffff80eccfe0(lVar6,lVar3);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar8 = (code *)invalidInstructionException();
    (*pcVar8)();
  }
  return local_258;
}

