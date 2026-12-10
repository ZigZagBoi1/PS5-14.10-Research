// ioctl__s3da @ ffffffff806a4140  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__s3da(undefined8 param_1,long param_2,undefined4 *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  
  iVar1 = -0xd;
  if (param_2 < 0x8010a602) {
    if (param_2 == 0x8004a603) {
      if (param_3 != (undefined4 *)0x0) {
        iVar1 = FUN_ffffffff80a40ae0(*param_3);
        goto LAB_ffffffff806a41c8;
      }
    }
    else {
      if (param_2 != 0x8004a604) goto LAB_ffffffff806a41c8;
      if (param_3 != (undefined4 *)0x0) {
        iVar1 = FUN_ffffffff80a40b80(*param_3);
        goto LAB_ffffffff806a41c8;
      }
    }
  }
  else if (param_2 == 0x8010a602) {
    if (param_3 != (undefined4 *)0x0) {
      iVar1 = FUN_ffffffff80a40e60(*param_3,*(undefined8 *)(param_3 + 2));
      goto LAB_ffffffff806a41c8;
    }
  }
  else {
    if (param_2 != 0x8018a601) goto LAB_ffffffff806a41c8;
    if (param_3 != (undefined4 *)0x0) {
      iVar1 = ref_s3daTempBuff(*param_3,*(undefined8 *)(param_3 + 2),param_3[4]);
      goto LAB_ffffffff806a41c8;
    }
  }
  iVar1 = -0xb;
LAB_ffffffff806a41c8:
  *(long *)(param_5 + 0x408) = (long)iVar1;
  return 0;
}

