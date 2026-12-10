// ioctl__null @ ffffffff80b213c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__null(undefined8 param_1,long param_2,int *param_3,undefined8 param_4,undefined8 param_5)

{
  undefined8 uVar1;
  
  if (param_2 == 0x8004667e) {
    return 0;
  }
  if (param_2 != 0x8004667d) {
    if (param_2 == 0x80046485) {
      uVar1 = FUN_ffffffff809f53a0(0,0,param_5);
      return uVar1;
    }
    return 0xfffffffd;
  }
  uVar1 = 0x16;
  if (*param_3 == 0) {
    uVar1 = 0;
  }
  return uVar1;
}

