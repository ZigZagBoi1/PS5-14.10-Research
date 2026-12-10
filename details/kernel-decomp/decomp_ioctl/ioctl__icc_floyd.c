// ioctl__icc_floyd @ ffffffff809c8f60  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__icc_floyd(undefined8 param_1,long param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  if (param_2 == 0x400eb701) {
    uVar1 = FUN_ffffffff809c8f80(param_3);
    return uVar1;
  }
  return 0x19;
}

