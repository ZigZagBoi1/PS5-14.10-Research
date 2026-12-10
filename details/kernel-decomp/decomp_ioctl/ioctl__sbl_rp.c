// ioctl__sbl_rp @ ffffffff80733280  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__sbl_rp(undefined8 param_1,long param_2,int *param_3)

{
  ulong uVar1;
  code *pcVar2;
  int iVar3;
  undefined8 uVar4;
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
  
  local_38 = __stack_chk_guard;
  uVar4 = 0xfffffffd;
  if (param_2 == 0xc1385201) {
    uVar1 = *(ulong *)(param_3 + 0x46);
    iVar3 = -0x25;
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
    local_b8 = 0;
    if ((uVar1 < 0x101) && (iVar3 = -0x16, *(long *)(param_3 + 0x4c) == 0xc)) {
      sx_xlock(&DAT_ffffffff837c4088,0,0,0);
      local_b8 = 0x801;
      memcpy(&DAT_ffffffff837c8000,param_3 + 5,uVar1);
      local_a0 = DAT_ffffffff837c8100;
      local_98 = DAT_ffffffff837c8100;
      local_90 = CONCAT44(local_90._4_4_,(int)uVar1);
      memcpy(&local_88,param_3 + 0x48,0xc);
      local_90 = CONCAT44(0xc,(undefined4)local_90);
      iVar3 = FUN_ffffffff80498290(&local_b8);
      if ((iVar3 == 0) && (iVar3 = local_b8._4_4_, local_b8._4_4_ == 0)) {
        memcpy(param_3 + 5,&DAT_ffffffff837c8000,uVar1);
        memcpy(param_3 + 1,&local_b0,0x10);
        iVar3 = 0;
      }
      sx_xunlock(&DAT_ffffffff837c4088,0,0);
    }
    uVar4 = 0;
    *param_3 = iVar3;
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar4;
}

