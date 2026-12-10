// ioctl__hmd_3da @ ffffffff80c196b0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd_3da(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  
  iVar1 = -0x7eeefefd;
  if (param_2 < 0x8008a03d) {
    if (param_2 == 0x2000a03e) {
      iVar1 = FUN_ffffffff80d3ddf0();
    }
    else if (param_2 == 0x2000a03f) {
      iVar1 = FUN_ffffffff80d3de70();
    }
    goto LAB_ffffffff80c19722;
  }
  if (param_2 == 0x8008a03d) {
    if (param_3 != (undefined8 *)0x0) {
      iVar1 = FUN_ffffffff80d3e110(*param_3);
      goto LAB_ffffffff80c19722;
    }
  }
  else {
    if (param_2 != 0x8010a03c) goto LAB_ffffffff80c19722;
    if (param_3 != (undefined8 *)0x0) {
      iVar1 = ref_hmdTempBuff(*param_3,*(undefined4 *)(param_3 + 1));
      goto LAB_ffffffff80c19722;
    }
  }
  iVar1 = -0x7eeefff7;
LAB_ffffffff80c19722:
  *(long *)(param_5 + 0x408) = (long)iVar1;
  return 0;
}

