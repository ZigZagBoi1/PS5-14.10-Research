// rootparam_verify_b2e600 @ ffffffff80b2e600  (PS5 kernel 14.22, Ghidra decompilation)


int rootparam_verify_b2e600
              (undefined8 param_1,ulong *param_2,long param_3,ulong param_4,int param_5,int param_6)

{
  code *pcVar1;
  long lVar2;
  ulong uVar3;
  int iVar4;
  int iVar5;
  ulong uVar6;
  long local_150;
  ulong local_148;
  long local_140;
  undefined8 local_138;
  ulong local_130;
  ulong local_128;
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
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  uVar6 = 0x100800;
  local_38 = __stack_chk_guard;
  local_140 = -1;
  local_c0 = 0;
  local_c8 = 0;
  local_d0 = 0;
  local_d8 = 0;
  local_e0 = 0;
  local_e8 = 0;
  local_f0 = 0;
  local_f8 = 0;
  local_100 = 0;
  local_108 = 0;
  local_110 = 0;
  local_118 = 0;
  local_120 = 0;
  local_128 = 0;
  local_130 = 0;
  local_138 = 0;
  local_148 = 0;
  local_150 = 0;
  if (param_5 == 0) {
    uVar6 = 0x8800;
  }
  sx_xlock(&DAT_ffffffff83db69a0,0,0,0);
  if (param_6 == 0) {
    DAT_ffffffff83db8438 = 1;
    DAT_ffffffff83db843c = param_5;
    memcpy(&DAT_ffffffff83db8440,param_3,0x800);
  }
  iVar4 = FUN_ffffffff80842c60(&local_148,&local_150,param_3,param_4,&DAT_ffffffff83dbc000,0x4000);
  if ((iVar4 == 0) && (iVar4 = sceSblServiceSpawn("8002100E",0,0,0,0,1,&local_140), iVar4 == 0)) {
    local_138 = (ulong)(ushort)(2 - (param_5 == 0));
    local_130 = local_148;
    local_128 = param_4;
    local_120 = pmap_kextract(&DAT_ffffffff83db8000);
    local_118 = CONCAT44(local_118._4_4_,param_6);
    iVar5 = sceSblServiceMailbox(local_140,&local_138);
    uVar3 = local_128;
    if (iVar5 == 0 && local_138._4_4_ == 0) {
      iVar4 = 0;
      if (((param_6 == 0) && (iVar4 = -0x26, local_130 < 0x801)) && (local_128 <= uVar6)) {
        memcpy(param_1,param_3 + local_130,local_128);
        iVar4 = 0;
        *param_2 = uVar3;
      }
    }
    else {
      iVar4 = local_138._4_4_;
      if (iVar5 != 0) {
        iVar4 = iVar5;
      }
    }
  }
  lVar2 = local_140;
  if (local_140 != -1) {
    local_40 = 0;
    local_48 = 0;
    local_50 = 0;
    local_58 = 0;
    local_60 = 0;
    local_68 = 0;
    local_70 = 0;
    local_78 = 0;
    local_80 = 0;
    local_88 = 0;
    local_90 = 0;
    local_98 = 0;
    local_a0 = 0;
    local_a8 = 0;
    local_b0 = 0;
    local_b8 = 0xffff;
    iVar5 = sceSblServiceMailbox(local_140,&local_b8);
    if (iVar5 == 0) {
      sceSblServiceWaitForExit(lVar2);
    }
  }
  if (local_150 != 0) {
    FUN_ffffffff80842c80();
  }
  sx_xunlock(&DAT_ffffffff83db69a0,0,0);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar4;
}

