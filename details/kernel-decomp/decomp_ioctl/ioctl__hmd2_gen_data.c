// ioctl__hmd2_gen_data @ ffffffff808dda70  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_gen_data(undefined8 param_1,long param_2,long param_3,undefined8 param_4,long param_5)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  iVar2 = FUN_ffffffff80e0c830();
  lVar3 = -0x758dfffc;
  if (param_2 != 0x8028be59 || iVar2 != 1) {
    if (param_2 == 0x2000be5a) {
      iVar2 = FUN_ffffffff80cfa1a0(param_1);
    }
    else if (param_2 == 0x2000be5b) {
      FUN_ffffffff80cfa230(param_1);
      iVar2 = 0;
    }
    else {
      iVar2 = -0x758deffd;
      if (param_2 == 0x8028be59) {
        if (param_3 == 0) {
          iVar2 = -0x758dfff7;
        }
        else {
          iVar2 = FUN_ffffffff80cfa8a0(uVar1,param_3);
        }
      }
    }
    lVar3 = (long)iVar2;
  }
  *(long *)(param_5 + 0x408) = lVar3;
  return 0;
}

