// ioctl__hmd_cr @ ffffffff80c197d0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd_cr(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  
  iVar1 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar1 == 0) {
    return 1;
  }
  iVar1 = -0x7eeefefd;
  if (param_2 < 0x8008a048) {
    if (param_2 == 0x2000a046) {
      iVar1 = FUN_ffffffff80d3e220();
    }
    else if (param_2 == 0x2000a047) {
      iVar1 = FUN_ffffffff80d3e2c0();
    }
    goto LAB_ffffffff80c19864;
  }
  if (param_2 == 0x8008a048) {
    if (param_3 != (undefined8 *)0x0) {
      iVar1 = FUN_ffffffff80d3e320(*param_3);
      goto LAB_ffffffff80c19864;
    }
  }
  else {
    if (param_2 != 0x8010a049) goto LAB_ffffffff80c19864;
    if (param_3 != (undefined8 *)0x0) {
      iVar1 = FUN_ffffffff80d3e3e0(*param_3,param_3[1]);
      goto LAB_ffffffff80c19864;
    }
  }
  iVar1 = -0x7eeefff7;
LAB_ffffffff80c19864:
  *(long *)(param_5 + 0x408) = (long)iVar1;
  return 0;
}

