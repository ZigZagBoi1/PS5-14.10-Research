// ioctl__full__zero @ ffffffff80b21360  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: zero_ioctl (cdevsw) */

undefined8 ioctl__full__zero(undefined8 param_1,long param_2,int *param_3)

{
  undefined8 uVar1;
  
  if (param_2 == 0x8004667e) {
    return 0;
  }
  if (param_2 != 0x8004667d) {
    return 0xfffffffd;
  }
  uVar1 = 0x16;
  if (*param_3 == 0) {
    uVar1 = 0;
  }
  return uVar1;
}

