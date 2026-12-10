// ioctl__bluetooth_hid @ ffffffff80996930  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__bluetooth_hid
          (undefined8 param_1,long param_2,undefined4 *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  
  if (param_2 == 0x8010a40b) {
    if (param_3 != (undefined4 *)0x0) {
      iVar1 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar1 == 0) {
        return 1;
      }
      iVar1 = FUN_ffffffff80e1cdd0(*param_3,*(undefined8 *)(param_3 + 2));
      goto LAB_ffffffff809969a6;
    }
  }
  else {
    iVar1 = -0x7eab7ffb;
    if (param_2 != 0x8004a40a) goto LAB_ffffffff809969a6;
    if (param_3 != (undefined4 *)0x0) {
      iVar1 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar1 == 0) {
        return 1;
      }
      iVar1 = FUN_ffffffff80e1cd20(*param_3);
      goto LAB_ffffffff809969a6;
    }
  }
  iVar1 = -0x7eab7fff;
LAB_ffffffff809969a6:
  *(long *)(param_5 + 0x408) = (long)iVar1;
  return 0;
}

