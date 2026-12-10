// ioctl__random @ ffffffff80818130  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__random(undefined8 param_1,long param_2)

{
  undefined8 uVar1;
  
  uVar1 = 0x19;
  if (param_2 - 0x8004667dU < 2) {
    uVar1 = 0;
  }
  return uVar1;
}

