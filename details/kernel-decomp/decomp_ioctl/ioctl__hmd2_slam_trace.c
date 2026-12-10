// ioctl__hmd2_slam_trace @ ffffffff808ddb90  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_slam_trace
          (undefined8 param_1,long param_2,undefined8 param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  long lVar2;
  
  if (param_2 == 0x2000bf22) {
    FUN_ffffffff80950340(1,1,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
    lVar2 = 0;
  }
  else {
    lVar2 = -0x758deffd;
    if (param_2 == 0x2000bf21) {
      iVar1 = hmd2_slam_trace(1,1,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
      lVar2 = (long)iVar1;
    }
  }
  *(long *)(param_5 + 0x408) = lVar2;
  return 0;
}

