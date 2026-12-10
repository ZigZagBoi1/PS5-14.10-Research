// ipmicmd_808fdaf0 @ ffffffff808fdaf0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_808fdaf0(long param_1,undefined8 *param_2,int *param_3)

{
  undefined8 uVar1;
  code *pcVar2;
  bool bVar3;
  int iVar4;
  ulong uVar5;
  long lVar6;
  uint uVar7;
  long lVar8;
  ulong uVar9;
  long *in_GS_OFFSET;
  undefined8 local_1f8;
  undefined8 local_1e8;
  undefined4 local_1dc;
  long local_1d8;
  int local_1cc;
  ulong local_1c8;
  uint local_1c0;
  ulong local_1b8;
  ulong local_1b0;
  uint local_1a8;
  ulong local_1a0;
  ulong local_198;
  uint local_190;
  ulong local_188 [4];
  undefined8 local_168;
  undefined8 local_160;
  undefined8 local_158;
  undefined8 local_150;
  undefined8 local_148;
  undefined8 local_140;
  undefined8 local_138;
  undefined8 local_130;
  undefined8 local_128;
  undefined8 local_120;
  undefined8 local_118;
  undefined8 local_110;
  undefined8 local_108;
  undefined8 local_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 local_e8;
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  undefined8 local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  uint local_88;
  int local_84;
  undefined8 local_80;
  undefined1 local_78 [32];
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  char local_40;
  undefined7 uStack_3f;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_1cc = -1;
  bzero(&local_58,0x20);
  uVar1 = param_2[1];
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyinstr",0);
  local_1f8 = copyinstr(uVar1,&local_58,0x19,0);
  if ((int)local_1f8 == 0) {
    if (local_40 == '\0') {
      FUN_ffffffff80e2b5f0(param_1,0x2700,0xffffffff,0xffffffff,0xffffffff,0,0,*param_2,&local_58);
      iVar4 = FUN_ffffffff80d2f940();
      pcVar2 = DAT_ffffffff83e369a0;
      if ((iVar4 != 0) && (DAT_ffffffff82ef1010 != 0)) {
        if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                -(long)DAT_ffffffff83e369a0 << 0x3d)) {
          FUN_ffffffff80658740(&DAT_ffffffff8243b5c0,DAT_ffffffff83e369a0);
        }
        (*pcVar2)(8,2,0x2700,local_58,local_50,local_48,CONCAT71(uStack_3f,local_40),0xffffffffffff,
                  0,*param_2);
      }
      local_1f8 = 0x16;
      if (param_2[2] == 0) {
        lVar8 = 0x20002;
        uVar5 = 0;
      }
      else {
        bzero(&local_1c8,0x150);
        uVar1 = param_2[2];
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
        local_1f8 = copyin(uVar1,&local_1c8,0x150);
        if ((int)local_1f8 == 0) {
          iVar4 = -1;
          if (local_1c8 < 0x151) {
            local_1f8 = 0x16;
            if ((ulong)local_1c0 < 0x11) {
              if (local_1b8 < 0x100001) {
                iVar4 = FUN_ffffffff80ae1a90(&local_58,"SceSaveData",0x19,0xffffffff);
                if (iVar4 == 0) {
                  uVar5 = 0x100000;
                }
                else {
                  iVar4 = FUN_ffffffff80ae1a90(&local_58,"SceNpEntAccess",0x19);
                  uVar5 = 0xfc00;
                  if (iVar4 == 0) {
                    uVar5 = 0x18000;
                  }
                }
                iVar4 = -1;
                if (uVar5 < local_1b0) {
                  local_1f8 = 0x16;
                  lVar8 = 0x20007;
                  uVar5 = local_1b0;
                }
                else {
                  local_1f8 = 0x16;
                  if ((ulong)local_1a8 < 0x11) {
                    if (local_1a0 < 0x100001) {
                      if (local_198 < 0x100001) {
                        uVar9 = (ulong)local_190;
                        if (uVar9 < 0x21) {
                          if (uVar9 != 0) {
                            lVar8 = 0;
                            do {
                              uVar5 = local_188[lVar8];
                              if (uVar5 - 0x80001 < 0xfffffffffff80000) {
                                lVar8 = 0x2000c;
                                local_1f8 = 0x16;
                                goto LAB_ffffffff808fdba0;
                              }
                              lVar8 = lVar8 + 1;
                            } while (local_190 != (uint)lVar8);
                          }
                          if (local_88 < 0x11) {
                            uVar5 = (ulong)local_84;
                            if (uVar5 < 2) {
                              if ((local_84 == 0) && (local_1c0 != 1)) {
                                local_1c0 = 1;
                              }
                              lVar6 = uma_zalloc(DAT_ffffffff8277e220,0,0x102,0xffffffff);
                              if (lVar6 == 0) {
                                lVar8 = 0x2000f;
                                local_1f8 = 0xc;
                                goto LAB_ffffffff808fdb98;
                              }
                              sx_init_flags(lVar6,"SceIpmiMgrConSx",0);
                              *(undefined4 *)(lVar6 + 0x20) = 0;
                              *(undefined8 *)(lVar6 + 0x38) = 0xffffffffffffffff;
                              *(undefined8 *)(lVar6 + 0x40) = 0;
                              *(undefined8 *)(lVar6 + 0x438) = 0;
                              *(long *)(lVar6 + 0x440) = lVar6 + 0x438;
                              *(undefined8 *)(lVar6 + 0x450) = 0;
                              *(long *)(lVar6 + 0x458) = lVar6 + 0x450;
                              FUN_ffffffff8074be60(lVar6);
                              FUN_ffffffff8074bf50(lVar6);
                              FUN_ffffffff80b67ac0(local_78,&local_58,0x19);
                              FUN_ffffffff80a96400(local_78,"SvResCh",0x20);
                              local_1f8 = FUN_ffffffff805a8370(local_78,0x2000,&local_1dc);
                              if ((int)local_1f8 == 0) {
                                local_1f8 = ipmi_create_kid(0x8004,&local_58,&local_1cc,&local_1d8);
                                if ((int)local_1f8 == 0) {
                                  FUN_ffffffff805a8450(local_1dc,0x100,local_1cc);
                                  *(undefined2 *)(lVar6 + 0x22) = 0x101;
                                  local_1f8 = 0;
                                  *(long *)(local_1d8 + 0x28) = lVar6;
                                  FUN_ffffffff80e78f30(lVar6,0,0,0);
                                  *(byte *)(lVar6 + 0x20) = *(byte *)(lVar6 + 0x20) | 1;
                                  *(undefined4 *)(lVar6 + 0x194) =
                                       *(undefined4 *)(*(long *)(param_1 + 8) + 0xbc);
                                  *(undefined4 *)(lVar6 + 0x1a8) = local_1dc;
                                  *(long *)(lVar6 + 0x198) = local_1d8;
                                  *(undefined8 *)(lVar6 + 0x1a0) = *param_2;
                                  *(uint *)(lVar6 + 0x58) = local_1c0;
                                  *(ulong *)(lVar6 + 0x60) = local_1b8;
                                  *(ulong *)(lVar6 + 0x68) = local_1b0;
                                  *(uint *)(lVar6 + 0x70) = local_1a8;
                                  *(ulong *)(lVar6 + 0x78) = local_1a0;
                                  *(ulong *)(lVar6 + 0x80) = local_198;
                                  *(uint *)(lVar6 + 0x88) = local_190;
                                  *(ulong *)(lVar6 + 0x90) = local_188[0];
                                  *(ulong *)(lVar6 + 0x98) = local_188[1];
                                  *(ulong *)(lVar6 + 0xa0) = local_188[2];
                                  *(ulong *)(lVar6 + 0xa8) = local_188[3];
                                  *(undefined8 *)(lVar6 + 0xb0) = local_168;
                                  *(undefined8 *)(lVar6 + 0xb8) = local_160;
                                  *(undefined8 *)(lVar6 + 0xc0) = local_158;
                                  *(undefined8 *)(lVar6 + 200) = local_150;
                                  *(undefined8 *)(lVar6 + 0xd0) = local_148;
                                  *(undefined8 *)(lVar6 + 0xd8) = local_140;
                                  *(undefined8 *)(lVar6 + 0xe0) = local_138;
                                  *(undefined8 *)(lVar6 + 0xe8) = local_130;
                                  *(undefined8 *)(lVar6 + 0xf0) = local_128;
                                  *(undefined8 *)(lVar6 + 0xf8) = local_120;
                                  *(undefined8 *)(lVar6 + 0x100) = local_118;
                                  *(undefined8 *)(lVar6 + 0x108) = local_110;
                                  *(undefined8 *)(lVar6 + 0x110) = local_108;
                                  *(undefined8 *)(lVar6 + 0x118) = local_100;
                                  *(undefined8 *)(lVar6 + 0x120) = local_f8;
                                  *(undefined8 *)(lVar6 + 0x128) = local_f0;
                                  *(undefined8 *)(lVar6 + 0x130) = local_e8;
                                  *(undefined8 *)(lVar6 + 0x138) = local_e0;
                                  *(undefined8 *)(lVar6 + 0x140) = local_d8;
                                  *(undefined8 *)(lVar6 + 0x148) = local_d0;
                                  *(undefined8 *)(lVar6 + 0x150) = local_c8;
                                  *(undefined8 *)(lVar6 + 0x158) = local_c0;
                                  *(undefined8 *)(lVar6 + 0x160) = local_b8;
                                  *(undefined8 *)(lVar6 + 0x168) = local_b0;
                                  *(undefined8 *)(lVar6 + 0x170) = local_a8;
                                  *(undefined8 *)(lVar6 + 0x178) = local_a0;
                                  *(undefined8 *)(lVar6 + 0x180) = local_98;
                                  *(undefined8 *)(lVar6 + 0x188) = local_90;
                                  *(uint *)(lVar6 + 400) = local_88;
                                  FUN_ffffffff809ce840(lVar6 + 0x1b8,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x1d8,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x1f8,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x218,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x238,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 600,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x278,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x298,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x2b8,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x2d8,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x2f8,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x318,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x338,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x358,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x378,0x21,0);
                                  FUN_ffffffff809ce840(lVar6 + 0x398,0x21,0);
                                  *(undefined8 *)(lVar6 + 0x1b0) = local_80;
                                  FUN_ffffffff80e798b0(lVar6,0,0);
                                  uVar7 = FUN_ffffffff80817330(local_1cc,0x8004,0);
                                  if (1 < uVar7) {
                                    FUN_ffffffff80a01050();
                                    FUN_ffffffff80a01710
                                              (0xffffffff808fe59d,(long)local_1cc,(long)(int)uVar7);
                                    FUN_ffffffff80ec8050
                                              (0x14,"syscallCreateClient() -> releaseKid(0x%08x)=%d"
                                               ,local_1cc,uVar7);
                    /* WARNING: Does not return */
                                    pcVar2 = (code *)invalidInstructionException();
                                    (*pcVar2)();
                                  }
                                  lVar8 = 0x20000;
                                  bVar3 = true;
                                  uVar5 = 0;
                                  uVar7 = 0;
                                  local_1e8 = 0;
                                  *param_3 = local_1cc;
                                  iVar4 = local_1cc;
                                  goto LAB_ffffffff808fdbbc;
                                }
                                FUN_ffffffff805a8500(local_1dc,0x3ffffff);
                                lVar8 = 0x20011;
                              }
                              else {
                                lVar8 = 0x20010;
                              }
                              uVar5 = 0;
                              uma_zfree(DAT_ffffffff8277e220,lVar6,0);
                              iVar4 = local_1cc;
                            }
                            else {
                              lVar8 = 0x2000e;
                              local_1f8 = 0x16;
                              iVar4 = -1;
                            }
                          }
                          else {
                            lVar8 = 0x2000d;
                            local_1f8 = 0x16;
                            uVar5 = uVar9;
                          }
                        }
                        else {
                          lVar8 = 0x2000b;
                          uVar5 = uVar9;
                        }
                      }
                      else {
                        lVar8 = 0x2000a;
                        uVar5 = local_198;
                      }
                    }
                    else {
                      lVar8 = 0x20009;
                      uVar5 = local_1a0;
                    }
                  }
                  else {
                    lVar8 = 0x20008;
                    uVar5 = (ulong)local_1a8;
                  }
                }
              }
              else {
                lVar8 = 0x20006;
                uVar5 = local_1b8;
              }
            }
            else {
              lVar8 = 0x20005;
              uVar5 = (ulong)local_1c0;
            }
          }
          else {
            local_1f8 = 0x16;
            lVar8 = 0x20004;
            uVar5 = local_1c8;
          }
          goto LAB_ffffffff808fdba0;
        }
        uVar5 = param_2[2];
        lVar8 = 0x20003;
      }
      goto LAB_ffffffff808fdb75;
    }
    lVar8 = 0x20001;
    local_1f8 = 0x3f;
LAB_ffffffff808fdb98:
    uVar5 = 0;
    iVar4 = -1;
  }
  else {
    uVar5 = param_2[1];
    lVar8 = 0x20000;
LAB_ffffffff808fdb75:
    iVar4 = -1;
  }
LAB_ffffffff808fdba0:
  uVar7 = (int)local_1f8 + 0x80020000;
  bVar3 = false;
  local_1e8 = 0xa0020320;
LAB_ffffffff808fdbbc:
  FUN_ffffffff80e2b5f0(param_1,0x2701,0xffffffff,iVar4,0xffffffff,uVar7,lVar8,uVar5,&local_58);
  iVar4 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar4 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8243b5e0,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x2701,local_58,local_50,local_48,CONCAT71(uStack_3f,local_40),
              (ulong)(uint)(local_1cc << 0x10) | 0xffff0000ffff,(ulong)uVar7 | lVar8 << 0x20,uVar5);
  }
  if ((!bVar3) && (lVar6 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar6 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar6 + 0x9c),lVar6 + 0x294,local_1e8,lVar8,uVar5);
    FUN_ffffffff80eccfe0(lVar6,local_1e8);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return local_1f8;
}

