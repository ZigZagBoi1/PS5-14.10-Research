// ioctl__icc_nvs @ ffffffff80d91370  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__icc_nvs(undefined8 param_1,long param_2)

{
  undefined8 uVar1;
  
  if (param_2 == 0x20009701) {
    uVar1 = FUN_ffffffff80d91390();
    return uVar1;
  }
  return 0x19;
}

