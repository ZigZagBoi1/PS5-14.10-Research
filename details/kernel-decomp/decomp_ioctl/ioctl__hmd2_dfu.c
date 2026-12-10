// ioctl__hmd2_dfu @ ffffffff808dd420  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_dfu(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  long lVar2;
  
  iVar1 = FUN_ffffffff80e0c830();
  if (iVar1 == 1) {
    lVar2 = -0x758dfffc;
    if ((param_2 - 0x2000bebdU < 2) || (iVar1 = -0x758deffd, param_2 == 0x8008bebf))
    goto LAB_ffffffff808dd4a8;
  }
  else if (param_2 == 0x8008bebf) {
    if (param_3 == (undefined8 *)0x0) {
      iVar1 = -0x758dfff7;
    }
    else {
      iVar1 = FUN_ffffffff80678ce0(*param_3);
    }
  }
  else if (param_2 == 0x2000bebe) {
    iVar1 = FUN_ffffffff80678c80();
  }
  else {
    iVar1 = -0x758deffd;
    if (param_2 == 0x2000bebd) {
      iVar1 = FUN_ffffffff80678bd0();
    }
  }
  lVar2 = (long)iVar1;
LAB_ffffffff808dd4a8:
  *(long *)(param_5 + 0x408) = lVar2;
  return 0;
}

