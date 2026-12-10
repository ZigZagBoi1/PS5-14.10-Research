// cloudsd_eae890 @ ffffffff80eae890  (PS5 kernel 14.22, Ghidra decompilation)


int cloudsd_eae890(long param_1,ulong *param_2,undefined4 param_3)

{
  code *pcVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  long local_140;
  undefined8 local_138;
  int iStack_134;
  undefined4 local_130;
  undefined4 local_12c;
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
  long local_30;
  
  local_30 = __stack_chk_guard;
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
  local_138 = 2;
  local_130 = *(undefined4 *)(param_1 + 0x28);
  local_12c = param_3;
  local_120 = pmap_kextract(&DAT_ffffffff84034000);
  local_118 = pmap_kextract(&DAT_ffffffff84038000);
  sx_xlock(param_1 + 8,0,0,0);
  if (*(int *)(param_1 + 0x120) == 0) {
    iVar3 = -0x32;
  }
  else {
    iVar3 = sceSblServiceSpawn("80021010",0,0,0,0,1,&local_140);
    if (iVar3 == 0) {
      iVar4 = sceSblServiceMailbox(local_140,&stack0xfffffffffffffec8);
      if (iVar4 == 0 && iStack_134 == 0) {
        iVar3 = -0x26;
        if ((local_128 & 0xffffffff) < 0x181) {
          *param_2 = local_128 & 0xffffffff;
          iVar3 = 0;
        }
      }
      else {
        iVar3 = iStack_134;
        if (iVar4 != 0) {
          iVar3 = iVar4;
        }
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
    iVar4 = sceSblServiceMailbox(local_140,&local_b8);
    if (iVar4 == 0) {
      sceSblServiceWaitForExit(lVar2);
    }
  }
  sx_xunlock(param_1 + 8,0,0);
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar3;
}

