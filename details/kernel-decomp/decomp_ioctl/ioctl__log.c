// ioctl__log @ ffffffff80e39060  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__log(undefined8 param_1,long param_2,int *param_3)

{
  int iVar1;
  undefined8 uVar2;
  
  if (param_2 < 0x8004667c) {
    if (param_2 == 0x4004667b) {
      iVar1 = FUN_ffffffff80939c10(&DAT_ffffffff8401b928);
    }
    else if (param_2 == 0x4004667f) {
      iVar1 = FUN_ffffffff80e61a40(DAT_ffffffff83e08a80);
    }
    else {
      if (param_2 != 0x40047477) {
        return 0x19;
      }
      iVar1 = FUN_ffffffff80939c10(&DAT_ffffffff8401b928);
      iVar1 = -iVar1;
    }
    *param_3 = iVar1;
  }
  else if (param_2 < 0x8004667e) {
    if (param_2 == 0x8004667c) {
      iVar1 = *param_3;
LAB_ffffffff80e39137:
      uVar2 = FUN_ffffffff809399e0(iVar1,&DAT_ffffffff8401b928);
      return uVar2;
    }
    if (param_2 != 0x8004667d) {
      return 0x19;
    }
    mtx_lock_flags(&DAT_ffffffff8401b990,0,0,0);
    DAT_ffffffff8401b8d0 = (DAT_ffffffff8401b8d0 & 0xfffffffb) + (uint)(*param_3 != 0) * 4;
    mtx_unlock_flags(&DAT_ffffffff8401b990,0,0,0);
  }
  else if (param_2 != 0x8004667e) {
    if (param_2 != 0x80047476) {
      return 0x19;
    }
    iVar1 = -*param_3;
    goto LAB_ffffffff80e39137;
  }
  return 0;
}

