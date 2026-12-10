// ipmicmd_8049f910 @ ffffffff8049f910  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_8049f910(long param_1,int param_2,undefined8 *param_3,undefined8 param_4)

{
  long lVar1;
  code *pcVar2;
  undefined4 uVar3;
  uint uVar4;
  ulong uVar5;
  long lVar6;
  long lVar7;
  int iVar8;
  int iVar9;
  undefined8 uVar10;
  ulong uVar11;
  uint uVar12;
  long *in_GS_OFFSET;
  undefined8 uVar13;
  undefined4 local_a8;
  uint local_a4;
  undefined1 local_a0 [32];
  byte local_80;
  ulong local_70;
  long local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_68 = 0;
  local_70 = 0x3100000;
  local_a4 = 0xffffffff;
  local_a8 = 0xffffffff;
  FUN_ffffffff8074b350(local_a0);
  local_58 = 0;
  if (*(int *)(param_1 + 0x398) == 2) {
    *(undefined4 *)(param_1 + 0x398) = 0;
    uVar10 = *param_3;
    uVar13 = 1;
  }
  else {
    if (*(int *)(param_1 + 0x398) != 0) {
      printf("[IPMIMGR](%d):ERROR: ",0x265);
      printf("[t:0x%08x] syscallSendReceiveDisconnect(), td_ipmisysretry=%d\n",
             *(undefined4 *)(param_1 + 0x9c),*(undefined4 *)(param_1 + 0x398));
      local_68 = (long)*(int *)(param_1 + 0x398);
      iVar8 = 0x16;
      local_60 = 0xa0020320;
      goto LAB_ffffffff8049fa77;
    }
    iVar8 = FUN_ffffffff8049fc60(param_1,param_2,&local_a4,&local_58,param_4,&local_70,local_a0);
    if (iVar8 != 0) goto LAB_ffffffff8049fa77;
    uVar10 = *param_3;
    uVar13 = 0;
  }
  iVar8 = FUN_ffffffff804a0310
                    (param_1,param_2,uVar10,&local_a4,&local_a8,&local_58,param_4,uVar13,&local_70,
                     local_a0);
LAB_ffffffff8049fa77:
  lVar6 = local_68;
  uVar5 = local_70;
  uVar4 = local_a4;
  uVar3 = local_a8;
  uVar11 = local_70 & 0xffffffff;
  uVar12 = iVar8 + 0x80020000;
  if (iVar8 == 0) {
    uVar12 = 0;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x2707,local_a4,param_2,local_a8,uVar12,uVar11,local_68,&local_58);
  iVar9 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar9 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd2d00,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x2707,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              CONCAT44(uVar3,uVar4 & 0xffff | param_2 << 0x10) & 0xffffffffffff,
              (ulong)uVar12 | uVar5 << 0x20,lVar6);
  }
  lVar7 = local_60;
  if ((local_60 != 0) &&
     (lVar1 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar1 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar1 + 0x9c),lVar1 + 0x294,lVar7,uVar11,lVar6);
    FUN_ffffffff80eccfe0(lVar1,lVar7);
  }
  if ((local_80 & 1) != 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00f10(0xffffffff8049fc0e);
    FUN_ffffffff80ec8050(0x20,"syscallSendReceiveDisconnect(), BlockTimeInfo is linked.");
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar8;
}

