// ioctl__ctrlp @ ffffffff80eda3c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__ctrlp(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  
  iVar1 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar1 == 0) {
    return 1;
  }
  iVar1 = -0x7f5dfffe;
  if (param_2 < 0x80044301) {
    if (param_2 < 0x40044305) {
      if (param_2 == 0x20004302) {
        iVar1 = FUN_ffffffff80940830();
      }
      else if (param_2 == 0x20004304) {
        iVar1 = FUN_ffffffff80940230();
      }
    }
    else if (param_2 == 0x40044305) {
      iVar1 = FUN_ffffffff8093fc10(param_3);
    }
    else if (param_2 == 0x40044308) {
      iVar1 = FUN_ffffffff80941c80(param_3);
    }
  }
  else if (param_2 < 0x80044309) {
    if (param_2 == 0x80044301) {
      iVar1 = FUN_ffffffff809406a0(*(undefined4 *)param_3);
    }
    else if (param_2 == 0x80044303) {
      iVar1 = ref_ctrlp_usleep(*(undefined4 *)param_3);
    }
  }
  else if (param_2 == 0x80044309) {
    iVar1 = FUN_ffffffff80940430(*(undefined4 *)param_3);
  }
  else {
    if (param_2 == 0x80184307) {
      if (param_3 != (undefined8 *)0x0) {
        iVar1 = FUN_ffffffff809408a0
                          (*param_3,*(undefined4 *)(param_3 + 1),
                           *(undefined4 *)((long)param_3 + 0xc),*(undefined4 *)(param_3 + 2));
        goto LAB_ffffffff80eda4ff;
      }
    }
    else {
      if (param_2 != 0x80204306) goto LAB_ffffffff80eda4ff;
      if (param_3 != (undefined8 *)0x0) {
        iVar1 = FUN_ffffffff809416e0
                          (*param_3,*(undefined4 *)(param_3 + 1),
                           *(undefined4 *)((long)param_3 + 0xc),param_3[2],param_3[3]);
        goto LAB_ffffffff80eda4ff;
      }
    }
    iVar1 = -0x7f5dffff;
  }
LAB_ffffffff80eda4ff:
  *(long *)(param_5 + 0x408) = (long)iVar1;
  return 0;
}

