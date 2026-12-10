// ioctl__hmd_snsr @ ffffffff80c19580  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd_snsr(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  undefined4 uVar1;
  int iVar2;
  
  iVar2 = -0x7eeefefd;
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  if (param_2 < 0x8004a037) {
    if (param_2 == 0x2000a034) {
      iVar2 = FUN_ffffffff80d3a9d0(uVar1);
      goto LAB_ffffffff80c19676;
    }
    if (param_2 == 0x2000a035) {
      iVar2 = FUN_ffffffff80d3aa60();
      goto LAB_ffffffff80c19676;
    }
    if (param_2 != 0x8004a036) goto LAB_ffffffff80c19676;
    if (param_3 != (undefined8 *)0x0) {
      iVar2 = FUN_ffffffff80d3af40(uVar1,*(undefined4 *)param_3);
      goto LAB_ffffffff80c19676;
    }
  }
  else if (param_2 < 0x8010a039) {
    if (param_2 == 0x8004a037) {
      if (param_3 != (undefined8 *)0x0) {
        iVar2 = FUN_ffffffff80d3b1a0
                          (uVar1,*(undefined4 *)param_3,
                           *(undefined4 *)(*(long *)(param_5 + 8) + 0x5d4));
        goto LAB_ffffffff80c19676;
      }
    }
    else {
      if (param_2 != 0x8008a033) goto LAB_ffffffff80c19676;
      if (param_3 != (undefined8 *)0x0) {
        iVar2 = FUN_ffffffff80d3b6b0(*param_3);
        goto LAB_ffffffff80c19676;
      }
    }
  }
  else if (param_2 == 0x8010a039) {
    if (param_3 != (undefined8 *)0x0) {
      iVar2 = FUN_ffffffff80d3aac0(uVar1,*(undefined4 *)param_3,param_3[1]);
      goto LAB_ffffffff80c19676;
    }
  }
  else {
    if (param_2 != 0x8020a038) goto LAB_ffffffff80c19676;
    if (param_3 != (undefined8 *)0x0) {
      iVar2 = FUN_ffffffff80d3ac60
                        (uVar1,*(undefined4 *)param_3,param_3[1],*(undefined4 *)(param_3 + 2),
                         param_3[3]);
      goto LAB_ffffffff80c19676;
    }
  }
  iVar2 = -0x7eeefff7;
LAB_ffffffff80c19676:
  *(long *)(param_5 + 0x408) = (long)iVar2;
  return 0;
}

