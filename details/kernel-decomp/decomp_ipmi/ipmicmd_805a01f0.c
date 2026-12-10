// ipmicmd_805a01f0 @ ffffffff805a01f0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_805a01f0(long param_1,undefined8 *param_2,uint *param_3)

{
  undefined8 uVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  undefined8 *puVar5;
  uint uVar6;
  ulong uVar7;
  ulong uVar8;
  long lVar9;
  undefined8 *puVar10;
  uint uVar11;
  long lVar12;
  long *in_GS_OFFSET;
  long local_318;
  int local_30c;
  ulong local_300;
  ulong local_2f8;
  undefined8 local_2f0;
  int local_2e4;
  long local_2e0;
  long local_2d8;
  uint local_2cc;
  undefined1 local_2c8 [8];
  int local_2c0;
  ulong local_2b8;
  long local_2b0;
  int local_2a8;
  ulong local_2a0;
  long local_298;
  int local_288;
  undefined8 auStack_280 [33];
  int local_178 [32];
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
  undefined8 local_88;
  undefined8 local_80;
  undefined1 local_78 [32];
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_2cc = 0xffffffff;
  local_58 = 0;
  FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
  lVar9 = DAT_ffffffff8277e218;
  for (puVar10 = *(undefined8 **)(DAT_ffffffff8277e218 + 0x38); puVar10 != (undefined8 *)0x0;
      puVar10 = (undefined8 *)*puVar10) {
    if (((*(byte *)((long)puVar10 + 0x15) & 5) == 0) &&
       (*(int *)((long)puVar10 + 0x4c) == *(int *)(param_1 + 0x9c))) {
      FUN_ffffffff80460ce0(local_2c8,puVar10 + 0xf,0x150);
      local_30c = *(int *)(puVar10 + 3);
      uVar11 = *(uint *)(puVar10 + 9);
      uVar8 = (ulong)uVar11;
      local_300 = 0;
      FUN_ffffffff80e798b0(lVar9,0,0);
      iVar3 = ipmi_acquire_kid(uVar8,0x8001,&local_2d8,0x3ffffff);
      if (iVar3 != 0) {
        lVar9 = 0x40001;
        goto LAB_ffffffff805a035a;
      }
      FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_2d8 + 0x18),0x20);
      FUN_ffffffff80817330(uVar11,0x8001,0);
      FUN_ffffffff80e2b5f0(param_1,0x4700,uVar8,local_30c,0xffffffff,0,0,*param_2,&local_58);
      iVar3 = FUN_ffffffff80d2f940();
      pcVar2 = DAT_ffffffff83e369a0;
      if ((iVar3 != 0) && (DAT_ffffffff82ef1010 != 0)) {
        if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                -(long)DAT_ffffffff83e369a0 << 0x3d)) {
          FUN_ffffffff80658740(&DAT_ffffffff81cde440,DAT_ffffffff83e369a0);
        }
        (*pcVar2)(8,2,0x4700,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                  uVar8 & 0xffff | (ulong)(uint)(local_30c << 0x10) | 0xffff00000000,0,*param_2);
      }
      local_318 = 0xa0020320;
      iVar3 = 0x16;
      if (param_2[1] == 0) {
        lVar9 = 0x40002;
        local_300 = 0;
        goto LAB_ffffffff805a035a;
      }
      bzero(&local_2f8,0x10);
      uVar1 = param_2[1];
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar4 = copyin(uVar1,&local_2f8,0x10);
      if (iVar4 != 0) {
        local_300 = param_2[1];
        lVar9 = 0x40003;
        iVar3 = iVar4;
        goto LAB_ffffffff805a035a;
      }
      lVar9 = 0x40004;
      local_300 = local_2f8;
      if (0x10 < local_2f8) goto LAB_ffffffff805a035a;
      local_b8 = 0xffffffffffffffff;
      local_b0 = 0xffffffffffffffff;
      local_a8 = 0xffffffffffffffff;
      local_a0 = 0xffffffffffffffff;
      local_98 = 0xffffffffffffffff;
      local_90 = 0xffffffffffffffff;
      local_88 = 0xffffffffffffffff;
      local_f8 = 0xffffffffffffffff;
      local_f0 = 0xffffffffffffffff;
      local_e8 = 0xffffffffffffffff;
      local_e0 = 0xffffffffffffffff;
      local_d8 = 0xffffffffffffffff;
      local_d0 = 0xffffffffffffffff;
      local_c8 = 0xffffffffffffffff;
      local_178[0] = -1;
      local_178[1] = -1;
      local_178[2] = -1;
      local_178[3] = -1;
      local_178[4] = -1;
      local_178[5] = -1;
      local_178[6] = -1;
      local_178[7] = -1;
      local_178[8] = -1;
      local_178[9] = -1;
      local_178[10] = -1;
      local_178[0xb] = -1;
      local_178[0xc] = -1;
      local_178[0xd] = -1;
      local_178[0xe] = -1;
      local_178[0xf] = -1;
      local_178[0x10] = -1;
      local_178[0x11] = -1;
      local_178[0x12] = -1;
      local_178[0x13] = -1;
      local_178[0x14] = -1;
      local_178[0x15] = -1;
      local_178[0x16] = -1;
      local_178[0x17] = -1;
      local_178[0x18] = -1;
      local_178[0x19] = -1;
      local_178[0x1a] = -1;
      local_178[0x1b] = -1;
      local_178[0x1c] = -1;
      local_178[0x1d] = -1;
      local_2e4 = -1;
      local_80 = 0xffffffffffffffff;
      local_c0 = 0xffffffffffffffff;
      local_178[0x1e] = -1;
      local_178[0x1f] = -1;
      FUN_ffffffff80b67ac0(local_78,&local_58,0x19);
      FUN_ffffffff80a96400(local_78,"ReqCh",0x20);
      if (local_2a0 < local_2b8) {
        local_2a0 = local_2b8;
      }
      uVar7 = 0x2000;
      if (local_2a0 - 0x1f01 < 0xffffffffffffdfff) {
        uVar7 = local_2a0 + 0x40ff & 0xffffffffffffc000;
      }
      iVar3 = FUN_ffffffff805a8370(local_78,uVar7,&local_2e4);
      if (iVar3 != 0) {
        lVar9 = 0x40005;
        goto LAB_ffffffff805a0825;
      }
      if (local_2c0 == 0) goto LAB_ffffffff805a0be4;
      local_300 = 0;
      uVar7 = 0x2000;
      if (local_2b0 - 0x1f01U < 0xffffffffffffdfff) {
        uVar7 = local_2b0 + 0x40ffU & 0xffffffffffffc000;
      }
      iVar4 = 0;
      goto LAB_ffffffff805a0b82;
    }
  }
  local_300 = 0;
  FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
  printf("[IPMIMGR](%d):ERROR: ",0x698);
  local_30c = -1;
  printf("syscallCreateSession(0x%08x), ConnectRequest not found.\n",0xffffffff);
  iVar3 = 0x16;
  lVar9 = 0x40000;
  uVar8 = 0xffffffff;
LAB_ffffffff805a035a:
  local_318 = 0xa0020320;
  uVar11 = iVar3 + 0x80020000;
  goto LAB_ffffffff805a0361;
  while (iVar4 = iVar4 + 1, local_2c0 != iVar4) {
LAB_ffffffff805a0b82:
    FUN_ffffffff80b67ac0(local_78,&local_58,0x19);
    lVar9 = FUN_ffffffff80a41b80(local_78);
    FUN_ffffffff806b7ef0(local_78 + lVar9,7,"ScCh%02d",iVar4);
    iVar3 = FUN_ffffffff805a8370(local_78,uVar7,local_78 + (long)iVar4 * 4 + -0x40);
    if (iVar3 != 0) {
      lVar9 = 0x40006;
      goto LAB_ffffffff805a0830;
    }
  }
LAB_ffffffff805a0be4:
  if (local_2a8 != 0) {
    local_300 = 0;
    uVar7 = 0x2000;
    if (local_298 - 0x1f01U < 0xffffffffffffdfff) {
      uVar7 = local_298 + 0x40ffU & 0xffffffffffffc000;
    }
    iVar4 = 0;
    do {
      FUN_ffffffff80b67ac0(local_78,&local_58,0x19);
      lVar9 = FUN_ffffffff80a41b80(local_78);
      FUN_ffffffff806b7ef0(local_78 + lVar9,7,"AcCh%02d",iVar4);
      iVar3 = FUN_ffffffff805a8370(local_78,uVar7,local_178 + (long)iVar4 + 0x20);
      if (iVar3 != 0) {
        lVar9 = 0x40007;
        goto LAB_ffffffff805a0830;
      }
      iVar4 = iVar4 + 1;
    } while (local_2a8 != iVar4);
  }
  if (local_288 != 0) {
    local_300 = 0;
    iVar4 = 0;
    do {
      FUN_ffffffff80b67ac0(local_78,&local_58,0x19);
      lVar9 = FUN_ffffffff80a41b80(local_78);
      FUN_ffffffff806b7ef0(local_78 + lVar9,7,"MQCh%02d",iVar4);
      iVar3 = FUN_ffffffff805a8370(local_78,auStack_280[iVar4],local_178 + iVar4);
      if (iVar3 != 0) {
        lVar9 = 0x40008;
        goto LAB_ffffffff805a0830;
      }
      iVar4 = iVar4 + 1;
    } while (local_288 != iVar4);
  }
  iVar3 = ipmi_create_kid(0x8002,&local_58,&local_2cc,&local_2e0);
  if (iVar3 == 0) {
    iVar3 = ipmi_acquire_kid(uVar8,0x8001,&local_2d8,0x3ffffff);
    if (iVar3 == 0) {
      FUN_ffffffff805a8450(local_2e4,0x200,local_2cc);
      if (local_2c0 != 0) {
        iVar3 = 0;
        do {
          FUN_ffffffff805a8450
                    (*(undefined4 *)(local_78 + (long)iVar3 * 4 + -0x40),iVar3 + 0x240,local_2cc);
          iVar3 = iVar3 + 1;
        } while (local_2c0 != iVar3);
      }
      if (local_2a8 != 0) {
        iVar3 = 0;
        do {
          FUN_ffffffff805a8450(local_178[(long)iVar3 + 0x20],iVar3 + 0x280,local_2cc);
          iVar3 = iVar3 + 1;
        } while (local_2a8 != iVar3);
      }
      if (local_288 != 0) {
        iVar3 = 0;
        do {
          FUN_ffffffff805a8450(local_178[iVar3],iVar3 + 0x2c0,local_2cc);
          iVar3 = iVar3 + 1;
        } while (local_288 != iVar3);
      }
      local_300 = 0;
      FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
      FUN_ffffffff80e78f30(local_2d8 + 0x28,0,0,0);
      if (*(int *)(local_2d8 + 4) == 0) {
        if (*(int *)(local_2d8 + 0x74) == 0x40) {
          iVar3 = 0x23;
          lVar9 = 0x4000c;
          local_300 = 0x40;
        }
        else {
          lVar12 = *(long *)(local_2d8 + 0x60);
          iVar3 = 3;
          lVar9 = 0x4000d;
          if (lVar12 != 0) {
            while( true ) {
              FUN_ffffffff80e78f30(lVar12,0,0,0);
              if ((((*(long *)(lVar12 + 0x198) != 0) &&
                   (*(int *)(*(long *)(lVar12 + 0x198) + 4) == 0)) && (*(int *)(lVar12 + 0x48) == 1)
                  ) && (*(int *)(lVar12 + 0x4c) == *(int *)(param_1 + 0x9c))) break;
              FUN_ffffffff80e798b0(lVar12,0,0);
              lVar12 = *(long *)(lVar12 + 0x28);
              if (lVar12 == 0) goto LAB_ffffffff805a10b7;
            }
            local_300 = (ulong)*(uint *)(lVar12 + 0x20);
            if ((*(uint *)(lVar12 + 0x20) & 0xffff0004) == 0x2010004) {
              local_300 = (ulong)(int)*(uint *)(lVar12 + 0x38);
              if (*(uint *)(lVar12 + 0x38) == uVar11) {
                local_300 = (ulong)*(int *)(lVar12 + 0x3c);
                if (*(int *)(lVar12 + 0x3c) == *(int *)(*(long *)(param_1 + 8) + 0xbc)) {
                  *(long *)(local_2e0 + 0x28) = lVar12;
                  FUN_ffffffff8074bf50(lVar12);
                  *(long *)(lVar12 + 0x460) = local_2e0;
                  *(uint *)(lVar12 + 0x20) = *(uint *)(lVar12 + 0x20) & 0xff00fffd | 0x20002;
                  *(int *)(lVar12 + 0x470) = local_2e4;
                  if (*(int *)(lVar12 + 0x58) != 0) {
                    uVar6 = 0;
                    do {
                      lVar9 = (long)(int)uVar6;
                      uVar6 = uVar6 + 1;
                      *(undefined4 *)(lVar12 + 0x478 + lVar9 * 0x18) =
                           *(undefined4 *)(local_78 + lVar9 * 4 + -0x40);
                    } while (uVar6 < *(uint *)(lVar12 + 0x58));
                  }
                  if (*(int *)(lVar12 + 0x70) != 0) {
                    uVar6 = 0;
                    do {
                      lVar9 = (long)(int)uVar6;
                      uVar6 = uVar6 + 1;
                      *(int *)(lVar12 + 0x5f8 + lVar9 * 0x28) = local_178[lVar9 + 0x20];
                    } while (uVar6 < *(uint *)(lVar12 + 0x70));
                  }
                  if (*(int *)(lVar12 + 0x88) != 0) {
                    uVar6 = 0;
                    do {
                      *(int *)(lVar12 + 0x878 + (long)(int)uVar6 * 4) = local_178[(int)uVar6];
                      uVar6 = uVar6 + 1;
                    } while (uVar6 < *(uint *)(lVar12 + 0x88));
                  }
                  *(undefined8 *)(lVar12 + 0x468) = *param_2;
                  *(undefined8 *)(lVar12 + 0x8f8) = local_2f0;
                  *(undefined4 *)(lVar12 + 0x900) = 1;
                  *(int *)(local_2d8 + 0x74) = *(int *)(local_2d8 + 0x74) + 1;
                  puVar5 = *(undefined8 **)(DAT_ffffffff8277e218 + 0x38);
                  if (puVar5 == (undefined8 *)0x0) {
LAB_ffffffff805a133b:
                    FUN_ffffffff80a01050();
                    FUN_ffffffff80a017c0
                              (0xffffffff805a133b,(long)*(int *)(param_1 + 0x9c),(long)(int)uVar11,
                               &local_58);
                    FUN_ffffffff80ec8050
                              (0x48,
                               "[0x%08x] syscallCreateSession(0x%08x:%s), pConnectRequest disappeared."
                               ,*(undefined4 *)(param_1 + 0x9c),uVar8,&local_58);
                    /* WARNING: Does not return */
                    pcVar2 = (code *)invalidInstructionException();
                    (*pcVar2)();
                  }
                  do {
                    if (((*(byte *)((long)puVar5 + 0x15) & 5) == 0) &&
                       (*(int *)((long)puVar5 + 0x4c) == *(int *)(param_1 + 0x9c)))
                    goto LAB_ffffffff805a1191;
                    puVar5 = (undefined8 *)*puVar5;
                  } while (puVar5 != (undefined8 *)0x0);
                  puVar5 = (undefined8 *)0x0;
LAB_ffffffff805a1191:
                  if (puVar5 != puVar10) goto LAB_ffffffff805a133b;
                  *(uint *)(puVar10 + 0xc) = local_2cc;
                  FUN_ffffffff80e798b0(lVar12,0,0);
                  FUN_ffffffff80e798b0(local_2d8 + 0x28,0,0);
                  FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
                  iVar3 = FUN_ffffffff80817330(local_2cc,0x8002,0);
                  if (iVar3 == 0) {
                    FUN_ffffffff805aa4f0(local_2e4,uVar8);
                  }
                  else if (iVar3 != 1) {
                    FUN_ffffffff80a01050();
                    FUN_ffffffff80a01710(0xffffffff805a11f1,(long)(int)local_2cc,(long)iVar3);
                    FUN_ffffffff80ec8050
                              (0x4c,"syscallCreateSession() -> releaseKid(0x%08x)=%d",local_2cc,
                               iVar3);
                    /* WARNING: Does not return */
                    pcVar2 = (code *)invalidInstructionException();
                    (*pcVar2)();
                  }
                  iVar3 = 0;
                  FUN_ffffffff80817330(uVar8,0x8001,0);
                  FUN_ffffffff80e2b5f0
                            (param_1,0x4701,uVar8,local_30c,local_2cc,0,0,*param_2,&local_58);
                  iVar4 = FUN_ffffffff80d2f940();
                  pcVar2 = DAT_ffffffff83e369a0;
                  if ((iVar4 != 0) && (DAT_ffffffff82ef1010 != 0)) {
                    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3
                            | -(long)DAT_ffffffff83e369a0 << 0x3d)) {
                      FUN_ffffffff80658740(&DAT_ffffffff81cde460,DAT_ffffffff83e369a0);
                    }
                    (*pcVar2)(8,2,0x4701,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                              uVar8 & 0xffff | (ulong)(uint)(local_30c << 0x10) |
                              (ulong)(local_2cc & 0xffff) << 0x20,0,*param_2);
                  }
                  *param_3 = local_2cc;
                  goto LAB_ffffffff805a0496;
                }
                lVar9 = 0x40010;
              }
              else {
                lVar9 = 0x4000f;
              }
            }
            else {
              lVar9 = 0x4000e;
            }
            local_318 = 0;
            FUN_ffffffff80e798b0(lVar12,0,0);
            goto LAB_ffffffff805a10c2;
          }
LAB_ffffffff805a10b7:
          local_300 = 0;
          local_318 = 0;
        }
      }
      else {
        iVar3 = 2;
        lVar9 = 0x4000b;
      }
LAB_ffffffff805a10c2:
      FUN_ffffffff80e798b0(local_2d8 + 0x28,0,0);
      FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
      FUN_ffffffff80817330(uVar8,0x8001,0);
    }
    else {
      iVar3 = 2;
      lVar9 = 0x4000a;
      local_300 = 0;
    }
    ipmi_destroy_kid(local_2cc,0x8002,*(undefined8 *)(param_1 + 8),0);
    FUN_ffffffff80817330(local_2cc,0x8002,0);
  }
  else {
    lVar9 = 0x40009;
LAB_ffffffff805a0825:
    local_300 = 0;
  }
LAB_ffffffff805a0830:
  if (local_2e4 != -1) {
    FUN_ffffffff805a8500(local_2e4,0x3ffffff);
  }
  if ((int)local_b8 != -1) {
    FUN_ffffffff805a8500(local_b8 & 0xffffffff,0x3ffffff);
  }
  if (local_b8._4_4_ != -1) {
    FUN_ffffffff805a8500(local_b8._4_4_,0x3ffffff);
  }
  if ((int)local_b0 != -1) {
    FUN_ffffffff805a8500(local_b0 & 0xffffffff,0x3ffffff);
  }
  if (local_b0._4_4_ != -1) {
    FUN_ffffffff805a8500(local_b0._4_4_,0x3ffffff);
  }
  if ((int)local_a8 != -1) {
    FUN_ffffffff805a8500(local_a8 & 0xffffffff,0x3ffffff);
  }
  if (local_a8._4_4_ != -1) {
    FUN_ffffffff805a8500(local_a8._4_4_,0x3ffffff);
  }
  if ((int)local_a0 != -1) {
    FUN_ffffffff805a8500(local_a0 & 0xffffffff,0x3ffffff);
  }
  if (local_a0._4_4_ != -1) {
    FUN_ffffffff805a8500(local_a0._4_4_,0x3ffffff);
  }
  if ((int)local_98 != -1) {
    FUN_ffffffff805a8500(local_98 & 0xffffffff,0x3ffffff);
  }
  if (local_98._4_4_ != -1) {
    FUN_ffffffff805a8500(local_98._4_4_,0x3ffffff);
  }
  if ((int)local_90 != -1) {
    FUN_ffffffff805a8500(local_90 & 0xffffffff,0x3ffffff);
  }
  if (local_90._4_4_ != -1) {
    FUN_ffffffff805a8500(local_90._4_4_,0x3ffffff);
  }
  if ((int)local_88 != -1) {
    FUN_ffffffff805a8500(local_88 & 0xffffffff,0x3ffffff);
  }
  if (local_88._4_4_ != -1) {
    FUN_ffffffff805a8500(local_88._4_4_,0x3ffffff);
  }
  if ((int)local_80 != -1) {
    FUN_ffffffff805a8500(local_80 & 0xffffffff,0x3ffffff);
  }
  if (local_80._4_4_ != -1) {
    FUN_ffffffff805a8500(local_80._4_4_,0x3ffffff);
  }
  if ((int)local_f8 != -1) {
    FUN_ffffffff805a8500(local_f8 & 0xffffffff,0x3ffffff);
  }
  if (local_f8._4_4_ != -1) {
    FUN_ffffffff805a8500(local_f8._4_4_,0x3ffffff);
  }
  if ((int)local_f0 != -1) {
    FUN_ffffffff805a8500(local_f0 & 0xffffffff,0x3ffffff);
  }
  if (local_f0._4_4_ != -1) {
    FUN_ffffffff805a8500(local_f0._4_4_,0x3ffffff);
  }
  if ((int)local_e8 != -1) {
    FUN_ffffffff805a8500(local_e8 & 0xffffffff,0x3ffffff);
  }
  if (local_e8._4_4_ != -1) {
    FUN_ffffffff805a8500(local_e8._4_4_,0x3ffffff);
  }
  if ((int)local_e0 != -1) {
    FUN_ffffffff805a8500(local_e0 & 0xffffffff,0x3ffffff);
  }
  if (local_e0._4_4_ != -1) {
    FUN_ffffffff805a8500(local_e0._4_4_,0x3ffffff);
  }
  if ((int)local_d8 != -1) {
    FUN_ffffffff805a8500(local_d8 & 0xffffffff,0x3ffffff);
  }
  if (local_d8._4_4_ != -1) {
    FUN_ffffffff805a8500(local_d8._4_4_,0x3ffffff);
  }
  if ((int)local_d0 != -1) {
    FUN_ffffffff805a8500(local_d0 & 0xffffffff,0x3ffffff);
  }
  if (local_d0._4_4_ != -1) {
    FUN_ffffffff805a8500(local_d0._4_4_,0x3ffffff);
  }
  if ((int)local_c8 != -1) {
    FUN_ffffffff805a8500(local_c8 & 0xffffffff,0x3ffffff);
  }
  if (local_c8._4_4_ != -1) {
    FUN_ffffffff805a8500(local_c8._4_4_,0x3ffffff);
  }
  if ((int)local_c0 != -1) {
    FUN_ffffffff805a8500(local_c0 & 0xffffffff,0x3ffffff);
  }
  if (local_c0._4_4_ != -1) {
    FUN_ffffffff805a8500(local_c0._4_4_,0x3ffffff);
  }
  lVar12 = 0;
  do {
    if (local_178[lVar12] != -1) {
      FUN_ffffffff805a8500(local_178[lVar12],0x3ffffff);
    }
    lVar12 = lVar12 + 1;
  } while (lVar12 != 0x20);
  uVar11 = iVar3 + 0x80020000;
  if (iVar3 == 0) {
    uVar11 = 0;
  }
LAB_ffffffff805a0361:
  FUN_ffffffff80e2b5f0(param_1,0x4701,uVar8,local_30c,local_2cc,uVar11,lVar9,local_300,&local_58);
  iVar4 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar4 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cde480,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x4701,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              CONCAT44(local_2cc,(uint)uVar8 & 0xffff | local_30c << 0x10) & 0xffffffffffff,
              (ulong)uVar11 | lVar9 << 0x20,local_300);
  }
  if ((local_318 != 0) &&
     (lVar12 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar12 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar12 + 0x9c),lVar12 + 0x294,local_318,lVar9,local_300);
    FUN_ffffffff80eccfe0(lVar12,local_318);
  }
LAB_ffffffff805a0496:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar3;
}

