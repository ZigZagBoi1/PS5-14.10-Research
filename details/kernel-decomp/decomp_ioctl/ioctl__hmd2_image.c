// ioctl__hmd2_image @ ffffffff808dd920  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_image(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,
                 long param_5)

{
  int iVar1;
  long lVar2;
  
  iVar1 = FUN_ffffffff80e0c830();
  lVar2 = -0x758dfffc;
  if (param_2 == 0x8018bf88 && iVar1 == 1) goto LAB_ffffffff808dd9d2;
  iVar1 = -0x758deffd;
  if (param_2 < 0x8010bf87) {
    if (param_2 == 0x2000bf85) {
      iVar1 = FUN_ffffffff809b1b80(param_1);
    }
    else if (param_2 == 0x2000bf86) {
      FUN_ffffffff809b2320(param_1);
      iVar1 = 0;
    }
  }
  else if (param_2 == 0x8010bf87) {
    if (param_3 == (undefined8 *)0x0) {
LAB_ffffffff808dd9cb:
      iVar1 = -0x758dfff7;
    }
    else {
      iVar1 = FUN_ffffffff809b23f0(param_1,param_3);
    }
  }
  else if (param_2 == 0x8018bf88) {
    if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd9cb;
    iVar1 = FUN_ffffffff809b2790(param_1,*param_3,*(undefined4 *)(param_3 + 1));
  }
  lVar2 = (long)iVar1;
LAB_ffffffff808dd9d2:
  *(long *)(param_5 + 0x408) = lVar2;
  return 0;
}

