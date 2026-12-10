// ioctl__sbi @ ffffffff80eb1280  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__sbi(undefined8 param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  uint uVar1;
  byte bVar2;
  int iVar3;
  undefined8 uVar4;
  long lVar5;
  
  iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar3 == 0) {
    uVar4 = 1;
  }
  else {
    uVar4 = 0x16;
    if (param_2 == 0xc008a502) {
      uVar1 = *param_3;
      if (uVar1 < 0x41) {
        lVar5 = DAT_ffffffff8404a630 + 0x20;
        mtx_lock_flags(lVar5,0,0,0);
        FUN_ffffffff80bf43d0(0x166c0,0x33);
        FUN_ffffffff80bf43d0(0x166c1,uVar1 + 1);
        FUN_ffffffff80bf43d0(0x166c0,0x31);
        FUN_ffffffff80bf3570(0x166c1);
        FUN_ffffffff80bf43d0(0x166c0,0x30);
        bVar2 = FUN_ffffffff80bf3570(0x166c1);
        mtx_unlock_flags(lVar5,0,0,0);
        uVar4 = 0;
        param_3[1] = bVar2 - 0x31;
      }
    }
    else if (param_2 == 0x4004a501) {
      lVar5 = DAT_ffffffff8404a630 + 0x20;
      mtx_lock_flags(lVar5,0,0,0);
      FUN_ffffffff80bf43d0(0x166c0,1);
      bVar2 = FUN_ffffffff80bf3570(0x166c1);
      FUN_ffffffff80bf43d0(0x166c0,0x10);
      FUN_ffffffff80bf3570(0x166c1);
      mtx_unlock_flags(lVar5,0,0,0);
      uVar4 = 0;
      *param_3 = (uint)bVar2;
    }
  }
  return uVar4;
}

