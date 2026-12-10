// ioctl__devctl @ ffffffff804c1460  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__devctl(undefined8 param_1,long param_2,int *param_3)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = 0x19;
  if (param_2 < 0x8004667d) {
    if (param_2 == 0x4004667b) {
      iVar1 = FUN_ffffffff80939c10(&DAT_ffffffff82f98860);
      *param_3 = iVar1;
      uVar2 = 0;
    }
    else if (param_2 == 0x8004667c) {
      uVar2 = FUN_ffffffff809399e0(*param_3,&DAT_ffffffff82f98860);
      return uVar2;
    }
  }
  else {
    if (param_2 == 0x8004667d) {
      DAT_ffffffff82f987cc = (uint)(*param_3 != 0);
      return 0;
    }
    if (param_2 == 0x8004667e) {
      DAT_ffffffff82f987c4 = (uint)(*param_3 != 0);
      return 0;
    }
  }
  return uVar2;
}

