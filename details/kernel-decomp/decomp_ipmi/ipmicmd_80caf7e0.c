// ipmicmd_80caf7e0 @ ffffffff80caf7e0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_80caf7e0(long param_1,undefined8 param_2,undefined4 *param_3,undefined8 param_4)

{
  uint uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  long lVar4;
  long lVar5;
  code *pcVar6;
  int iVar7;
  int iVar8;
  undefined4 uVar9;
  ulong uVar10;
  ulong uVar11;
  long *in_GS_OFFSET;
  undefined8 uVar12;
  undefined4 local_23c;
  undefined4 local_238;
  uint local_234;
  undefined1 local_230 [32];
  byte local_210;
  ulong local_200;
  ulong local_1f8;
  long local_1f0;
  undefined1 local_1e8;
  undefined7 uStack_1e7;
  undefined8 local_1e0;
  undefined8 local_1d8;
  undefined8 local_1d0;
  undefined1 local_1c8 [240];
  undefined1 local_d8 [160];
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_1f0 = 0;
  local_1f8 = 0;
  local_200 = 0x3200000;
  local_234 = 0xffffffff;
  local_238 = 0xffffffff;
  local_23c = 0x10;
  FUN_ffffffff8074b350(local_230);
  local_1e8 = 0;
  uVar11 = (ulong)(uint)param_3[1];
  if (10 < uVar11) {
    local_1f0 = 0xa002031f;
LAB_ffffffff80caf87f:
    iVar8 = 0x16;
    uVar10 = uVar11;
    goto LAB_ffffffff80caf909;
  }
  uVar10 = (ulong)(uint)param_3[2];
  if (uVar10 < 0xb) {
    uVar10 = (ulong)(int)param_3[10];
    if (1 < uVar10) {
      local_200 = CONCAT44(local_200._4_4_,0x3200002);
      goto LAB_ffffffff80caf901;
    }
    lVar4 = *(long *)(param_3 + 4);
    if (lVar4 == 0 && uVar11 != 0) {
      local_1f0 = 0xa002031f;
      local_200 = CONCAT44(local_200._4_4_,0x3200003);
      goto LAB_ffffffff80caf87f;
    }
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar8 = copyin(lVar4,local_d8,uVar11 << 4);
    if (iVar8 != 0) {
      uVar10 = *(ulong *)(param_3 + 4);
      local_1f0 = 0xa002031f;
      local_200 = CONCAT44(local_200._4_4_,0x3200005);
      goto LAB_ffffffff80caf909;
    }
    uVar1 = param_3[2];
    uVar12 = *(undefined8 *)(param_3 + 6);
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar8 = copyin(uVar12,local_1c8,(ulong)uVar1 * 0x18);
    if (iVar8 != 0) {
      uVar10 = *(ulong *)(param_3 + 6);
      local_1f0 = 0xa002031f;
      local_200 = CONCAT44(local_200._4_4_,0x3200006);
      goto LAB_ffffffff80caf909;
    }
    if (*(int *)(param_1 + 0x398) == 3) {
      *(undefined4 *)(param_1 + 0x398) = 0;
      uVar2 = *param_3;
      uVar3 = param_3[2];
      uVar9 = 0x10;
      uVar12 = 1;
LAB_ffffffff80cafca9:
      iVar8 = FUN_ffffffff80cb0a20
                        (param_1,param_2,uVar9,uVar2,uVar3,local_1c8,*(undefined8 *)(param_3 + 8),
                         *(undefined8 *)(param_3 + 6),&local_234,&local_238,&local_1e8,param_4,
                         uVar12,&local_200,local_230);
      if (iVar8 == 0) {
        iVar8 = 0;
        goto LAB_ffffffff80cafa08;
      }
    }
    else {
      if (*(int *)(param_1 + 0x398) != 0) {
        printf("[IPMIMGR](%d):ERROR: ",0x53b);
        printf("[t:0x%08x] syscallSendReceiveInvokeSyncMethod(), td_ipmisysretry=%d\n",
               *(undefined4 *)(param_1 + 0x9c),*(undefined4 *)(param_1 + 0x398));
        uVar11 = (ulong)*(int *)(param_1 + 0x398);
        local_1f0 = 0xa0020320;
        local_200 = CONCAT44(local_200._4_4_,0x3200007);
        goto LAB_ffffffff80caf87f;
      }
      iVar8 = FUN_ffffffff80cafd80
                        (param_1,param_2,*param_3,param_3[1],param_3[2],local_d8,local_1c8,
                         &local_23c,param_3[10],&local_234,&local_238,&local_1e8,param_4,&local_200,
                         local_230);
      if (iVar8 == 0) {
        uVar2 = *param_3;
        uVar3 = param_3[2];
        uVar12 = 0;
        uVar9 = local_23c;
        goto LAB_ffffffff80cafca9;
      }
    }
  }
  else {
    local_200 = CONCAT44(local_200._4_4_,0x3200001);
LAB_ffffffff80caf901:
    local_1f0 = 0xa002031f;
    iVar8 = 0x16;
LAB_ffffffff80caf909:
    local_1f8 = uVar10;
  }
  uVar11 = local_1f8;
  uVar1 = local_234;
  uVar2 = local_238;
  uVar3 = (undefined4)local_200;
  FUN_ffffffff80e2b5f0
            (param_1,0x2713,local_234,param_2,local_238,iVar8 + -0x7ffe0000,local_200 & 0xffffffff,
             local_1f8,&local_1e8);
  iVar7 = FUN_ffffffff80d2f940();
  pcVar6 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82ac5be0,DAT_ffffffff83e369a0);
    }
    (*pcVar6)(8,2,0x2713,CONCAT71(uStack_1e7,local_1e8),local_1e0,local_1d8,local_1d0,
              CONCAT44(uVar2,uVar1 & 0xffff | (int)param_2 << 0x10) & 0xffffffffffff,
              CONCAT44(uVar3,iVar8 + -0x7ffe0000),uVar11);
  }
LAB_ffffffff80cafa08:
  lVar4 = local_1f0;
  if ((local_1f0 != 0) &&
     (lVar5 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar5 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar5 + 0x9c),lVar5 + 0x294,lVar4,local_200 & 0xffffffff,local_1f8);
    FUN_ffffffff80eccfe0(lVar5,lVar4);
  }
  if ((local_210 & 1) != 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00f10(0xffffffff80cafd24);
    FUN_ffffffff80ec8050(0x54,"syscallSendReceiveInvokeSyncMethod(), BlockTimeInfo is linked.");
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return iVar8;
}

