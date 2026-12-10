// ipmicmd_808fd010 @ ffffffff808fd010  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_808fd010(long param_1,undefined8 *param_2,uint *param_3)

{
  undefined8 uVar1;
  long lVar2;
  long *plVar3;
  code *pcVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  uint uVar9;
  ulong uVar10;
  long *in_GS_OFFSET;
  long local_2d8;
  ulong local_2c8;
  ulong local_2c0;
  ulong local_2b8;
  int local_2b0;
  int local_2ac;
  int local_2a8;
  undefined8 local_2a0;
  undefined8 local_298;
  undefined4 local_28c;
  long local_288;
  uint local_27c;
  undefined4 auStack_278 [64];
  undefined4 auStack_178 [64];
  undefined1 local_78 [32];
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  char local_40;
  undefined7 uStack_3f;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_27c = 0xffffffff;
  iVar5 = FUN_ffffffff808119c0(*(undefined8 *)(param_1 + 0x140));
  if (iVar5 == 1) {
    lVar7 = 0;
    local_2d8 = 0;
    uVar10 = 0;
    iVar5 = 0x4e;
    goto LAB_ffffffff808fd0f7;
  }
  local_2d8 = 0xa0020320;
  bzero(&local_58,0x20);
  uVar1 = param_2[1];
  lVar7 = 0;
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyinstr",0);
  iVar5 = copyinstr(uVar1,&local_58,0x19,0);
  if (iVar5 == 0) {
    if (local_40 != '\0') {
      iVar5 = 0x3f;
      lVar7 = 1;
LAB_ffffffff808fd0ed:
      uVar10 = 0;
      goto LAB_ffffffff808fd0f0;
    }
    FUN_ffffffff80e2b5f0(param_1,0x1700,0xffffffff,0xffffffff,0xffffffff,0,0,*param_2,&local_58);
    iVar5 = FUN_ffffffff80d2f940();
    pcVar4 = DAT_ffffffff83e369a0;
    if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff8243b580,DAT_ffffffff83e369a0);
      }
      (*pcVar4)(8,2,0x1700,local_58,local_50,local_48,CONCAT71(uStack_3f,local_40),0xffffffffffff,0,
                *param_2);
    }
    iVar5 = FUN_ffffffff80ae1a90(&local_58,&DAT_ffffffff8157f61f,3);
    iVar6 = FUN_ffffffff80811680(*(undefined8 *)(param_1 + 0x140));
    if (iVar5 == 0) {
      if (iVar6 != 0) goto LAB_ffffffff808fd34b;
      iVar5 = 1;
      lVar7 = 2;
      uVar10 = 0;
    }
    else if (iVar6 == 1) {
      printf("[IPMIMGR](%d):ERROR: ",0xff);
      printf("[Bug #140942] IPMI server name created by the system process must be given \"Sce\" prefix.(%s)\n"
             ,&local_58);
      lVar7 = 3;
      uVar10 = 0;
      iVar5 = 1;
    }
    else {
LAB_ffffffff808fd34b:
      iVar5 = 0x16;
      if (param_2[2] == 0) {
        lVar7 = 4;
        uVar10 = 0;
      }
      else {
        bzero(&local_2c8,0x38);
        uVar1 = param_2[2];
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
        iVar6 = copyin(uVar1,&local_2c8,0x38);
        if (iVar6 == 0) {
          lVar7 = 6;
          uVar10 = local_2c8;
          if (local_2c8 < 0x39) {
            lVar7 = 7;
            uVar10 = local_2b8;
            if (local_2b8 < 0x100001) {
              lVar7 = 8;
              uVar10 = local_2c0;
              if (local_2c0 < 0x2001) {
                uVar10 = (ulong)local_2ac;
                if (uVar10 < 2) {
                  uVar10 = (ulong)local_2a8;
                  if (uVar10 < 2) {
                    uVar10 = (ulong)local_2b0;
                    if (uVar10 < 2) {
                      iVar5 = FUN_ffffffff808fda60(&local_58,&local_27c);
                      if (iVar5 == 2) {
                        FUN_ffffffff80b67ac0(local_78,&local_58,0x19);
                        FUN_ffffffff80a96400(local_78,&DAT_ffffffff814b8a03,0x20);
                        iVar5 = FUN_ffffffff805a8370(local_78,0x2000,&local_28c);
                        if (iVar5 == 0) {
                          iVar5 = ipmi_create_kid(0x8001,&local_58,&local_27c,&local_288);
                          if (iVar5 == 0) {
                            FUN_ffffffff805a8450(local_28c,0,local_27c);
                            FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
                            FUN_ffffffff80e78f30(local_288 + 0x28,0,0,0);
                            *(undefined4 *)(local_288 + 0x78) = local_28c;
                            *(undefined8 *)(local_288 + 0x48) = *param_2;
                            *(ulong *)(local_288 + 0x80) = local_2c0;
                            *(ulong *)(local_288 + 0x88) = local_2b8;
                            if (local_2b0 != 0) {
                              *(uint *)(local_288 + 0x7c) = *(uint *)(local_288 + 0x7c) | 0x10000;
                            }
                            if (local_2ac != 0) {
                              *(uint *)(local_288 + 0x7c) = *(uint *)(local_288 + 0x7c) | 0x20000;
                            }
                            if (local_2a8 != 0) {
                              *(uint *)(local_288 + 0x7c) = *(uint *)(local_288 + 0x7c) | 0x40000;
                            }
                            uVar10 = 0;
                            uVar9 = 0;
                            *(undefined8 *)(local_288 + 0x90) = local_2a0;
                            *(undefined8 *)(local_288 + 0x98) = local_298;
                            *(undefined1 *)(local_288 + 0x7c) = 2;
                            *(uint *)(local_288 + 0x7c) = *(uint *)(local_288 + 0x7c) | 0x100000;
                            *(undefined8 *)(local_288 + 0x50) = 0;
                            *(undefined8 *)(local_288 + 0x58) =
                                 *(undefined8 *)(DAT_ffffffff8277e218 + 0x28);
                            **(long **)(DAT_ffffffff8277e218 + 0x28) = local_288 + 0x28;
                            *(long *)(DAT_ffffffff8277e218 + 0x28) = local_288 + 0x50;
                            *(int *)(DAT_ffffffff8277e218 + 0x30) =
                                 *(int *)(DAT_ffffffff8277e218 + 0x30) + 1;
                            if (*(long **)(DAT_ffffffff8277e218 + 0x38) != (long *)0x0) {
                              plVar8 = *(long **)(DAT_ffffffff8277e218 + 0x38);
                              do {
                                if ((*(uint *)((long)plVar8 + 0x14) & 1) == 0) {
                                  FUN_ffffffff80a01050();
                                  FUN_ffffffff80a00f10(0xffffffff808fd9d5);
                                  FUN_ffffffff80ec8050
                                            (4,
                                             "!(pCurConnectRequest->flags & CONNECT_REQUEST_FLAG_LINKED)"
                                            );
                    /* WARNING: Does not return */
                                  pcVar4 = (code *)invalidInstructionException();
                                  (*pcVar4)();
                                }
                                plVar3 = (long *)*plVar8;
                                if ((*(uint *)((long)plVar8 + 0x14) & 0x500) == 0) {
                                  iVar5 = FUN_ffffffff80ae1a90(plVar8 + 5,&local_58,0x20);
                                  if (iVar5 == 0) {
                                    *(uint *)(plVar8 + 9) = local_27c;
                                    if (*(int *)(local_288 + 0x70) == 0x40) {
                                      *(byte *)((long)plVar8 + 0x15) =
                                           *(byte *)((long)plVar8 + 0x15) | 4;
                                      *(undefined4 *)((long)plVar8 + 100) = 0x23;
                                    }
                                    if ((*(byte *)(local_288 + 0x7e) & 1) == 0) {
                                      uVar9 = *(uint *)((long)plVar8 + 0x14);
                                      if (1 < *(uint *)(plVar8 + 0x10)) {
                                        uVar9 = uVar9 | 0x400;
                                        *(uint *)((long)plVar8 + 0x14) = uVar9;
                                        *(undefined4 *)((long)plVar8 + 100) = 0x16;
                                      }
                                    }
                                    else {
                                      uVar9 = *(uint *)((long)plVar8 + 0x14);
                                    }
                                    if (*(ulong *)(local_288 + 0x80) < (ulong)plVar8[10]) {
                                      uVar9 = uVar9 | 0x400;
                                      *(uint *)((long)plVar8 + 0x14) = uVar9;
                                      *(undefined4 *)((long)plVar8 + 100) = 0xc;
                                    }
                                    if (*(int *)((long)plVar8 + 0x24) !=
                                        *(int *)(*(long *)(param_1 + 8) + 0xbc)) {
                                      if (((uVar9 & 0x20000) == 0) &&
                                         ((*(byte *)(local_288 + 0x7e) & 2) == 0)) {
                                        uVar9 = uVar9 | 0x400;
                                        *(uint *)((long)plVar8 + 0x14) = uVar9;
                                        *(undefined4 *)((long)plVar8 + 100) = 1;
                                      }
                                      if (((uVar9 & 0x10000) != 0) &&
                                         ((*(byte *)(local_288 + 0x7e) & 4) == 0)) {
                                        uVar9 = uVar9 | 0x400;
                                        *(uint *)((long)plVar8 + 0x14) = uVar9;
                                        *(undefined4 *)((long)plVar8 + 100) = 0xd;
                                      }
                                    }
                                    if ((uVar9 & 0x400) == 0) {
                                      FUN_ffffffff80e78f30(plVar8[0xd],0,0,0);
                                      if ((*(byte *)(plVar8[0xd] + 0x20) & 4) != 0) {
                                        FUN_ffffffff80a01050();
                                        FUN_ffffffff80a00fa0
                                                  (0xffffffff808fda2b,
                                                   *(undefined4 *)(plVar8[0xd] + 0x20));
                                        FUN_ffffffff80ec8050
                                                  (8,
                                                  "flags(0x%08x) & CONNECTION_CB_FLAG_LINKED_SERVER_CB"
                                                  ,*(undefined4 *)(plVar8[0xd] + 0x20));
                    /* WARNING: Does not return */
                                        pcVar4 = (code *)invalidInstructionException();
                                        (*pcVar4)();
                                      }
                                      *(uint *)(plVar8[0xd] + 0x38) = local_27c;
                                      *(undefined4 *)(plVar8[0xd] + 0x3c) =
                                           *(undefined4 *)(*(long *)(param_1 + 8) + 0xbc);
                                      *(ulong *)(plVar8[0xd] + 0x40) = local_2b8;
                                      *(uint *)(plVar8[0xd] + 0x20) =
                                           *(uint *)(plVar8[0xd] + 0x20) | 4;
                                      *(undefined8 *)(plVar8[0xd] + 0x28) = 0;
                                      *(undefined8 *)(plVar8[0xd] + 0x30) =
                                           *(undefined8 *)(local_288 + 0x68);
                                      lVar7 = plVar8[0xd];
                                      **(long **)(local_288 + 0x68) = lVar7;
                                      *(long *)(local_288 + 0x68) = lVar7 + 0x28;
                                      *(int *)(local_288 + 0x70) = *(int *)(local_288 + 0x70) + 1;
                                      FUN_ffffffff80e798b0(plVar8[0xd],0,0);
                                      auStack_178[uVar10] = (int)plVar8[3];
                                      auStack_278[uVar10] = *(undefined4 *)((long)plVar8 + 0x1c);
                                      uVar10 = (ulong)((int)uVar10 + 1);
                                    }
                                    else {
                                      FUN_ffffffff80e329f0(plVar8);
                                    }
                                  }
                                }
                                uVar9 = (uint)uVar10;
                                plVar8 = plVar3;
                              } while (plVar3 != (long *)0x0);
                            }
                            FUN_ffffffff80e798b0(local_288 + 0x28,0,0);
                            FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
                            if (uVar9 != 0) {
                              uVar10 = 0;
                              do {
                                lVar7 = FUN_ffffffff80d917c0();
                                if (lVar7 == 0) {
                                  FUN_ffffffff80a01050();
                                  FUN_ffffffff80a00fa0(0xffffffff808fd9fb,&local_58);
                                  FUN_ffffffff80ec8050
                                            (0xc,"syscallCreateServer(%s), can not allocate Event.",
                                             &local_58);
                    /* WARNING: Does not return */
                                  pcVar4 = (code *)invalidInstructionException();
                                  (*pcVar4)();
                                }
                                *(undefined4 *)(lVar7 + 0x10) = 0x40;
                                *(undefined4 *)(lVar7 + 0x18) = auStack_178[uVar10];
                                *(undefined4 *)(lVar7 + 0x1c) = auStack_278[uVar10];
                                FUN_ffffffff80d923c0(local_288,lVar7);
                                uVar10 = uVar10 + 1;
                              } while (uVar9 != uVar10);
                            }
                            iVar5 = FUN_ffffffff80817330(local_27c,0x8001,0);
                            if (iVar5 == 0) {
                              iVar5 = FUN_ffffffff805aa4f0(local_28c,local_27c);
                              if (iVar5 != 0) {
                                FUN_ffffffff80c7dee0(local_27c,*(undefined8 *)(param_1 + 8),0);
                              }
                            }
                            else if (iVar5 != 1) {
                              FUN_ffffffff80a01050();
                              FUN_ffffffff80a01710
                                        (0xffffffff808fd910,(long)(int)local_27c,(long)iVar5);
                              FUN_ffffffff80ec8050
                                        (0x10,"syscallCreateServer() -> releaseKid(0x%08x)=%d",
                                         local_27c,iVar5);
                    /* WARNING: Does not return */
                              pcVar4 = (code *)invalidInstructionException();
                              (*pcVar4)();
                            }
                            iVar5 = 0;
                            local_2d8 = 0;
                            uVar10 = 0;
                            lVar7 = 0;
                            uVar9 = 0;
                            *param_3 = local_27c;
                            goto LAB_ffffffff808fd105;
                          }
                          FUN_ffffffff805a8500(local_28c,0x3ffffff);
                          lVar7 = 0xe;
                        }
                        else {
                          lVar7 = 0xd;
                        }
                        goto LAB_ffffffff808fd0ed;
                      }
                      iVar5 = 0x11;
                      lVar7 = 0xc;
                      uVar10 = 0;
                    }
                    else {
                      lVar7 = 0xb;
                    }
                  }
                  else {
                    lVar7 = 10;
                  }
                }
                else {
                  lVar7 = 9;
                }
              }
            }
          }
        }
        else {
          lVar7 = 5;
          uVar10 = param_2[2];
          iVar5 = iVar6;
        }
      }
    }
  }
  else {
    uVar10 = param_2[1];
LAB_ffffffff808fd0f0:
  }
LAB_ffffffff808fd0f7:
  uVar9 = iVar5 + 0x80020000;
LAB_ffffffff808fd105:
  FUN_ffffffff80e2b5f0(param_1,0x1701,local_27c,0xffffffff,0xffffffff,uVar9,lVar7,uVar10,&local_58);
  iVar6 = FUN_ffffffff80d2f940();
  pcVar4 = DAT_ffffffff83e369a0;
  if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8243b5a0,DAT_ffffffff83e369a0);
    }
    (*pcVar4)(8,2,0x1701,local_58,local_50,local_48,CONCAT71(uStack_3f,local_40),
              (ulong)local_27c | 0xffffffff0000,(ulong)uVar9 | lVar7 << 0x20,uVar10);
  }
  if ((local_2d8 != 0) &&
     (lVar2 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar2 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar2 + 0x9c),lVar2 + 0x294,local_2d8,lVar7,uVar10);
    FUN_ffffffff80eccfe0(lVar2,local_2d8);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar5;
}

