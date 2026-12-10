// ioctl__hmd2_leddet @ ffffffff808dd7a0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_leddet(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,
                  long param_5)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  iVar2 = FUN_ffffffff80e0c830();
  lVar3 = -0x758dfffc;
  if (param_2 == 0x8008bd2d && iVar2 == 1) goto LAB_ffffffff808dd89c;
  iVar2 = -0x758deffd;
  if (param_2 < 0x8010bd31) {
    if (param_2 == 0x2000bd2e) {
      iVar2 = FUN_ffffffff809ccfa0(param_1);
    }
    else if (param_2 == 0x2000bd2f) {
      FUN_ffffffff809cd030(param_1);
      iVar2 = 0;
    }
    else if (param_2 == 0x8008bd2d) {
      if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd895;
      iVar2 = FUN_ffffffff809cd810(uVar1,*param_3);
    }
  }
  else if (param_2 == 0x8010bd31) {
    if (param_3 == (undefined8 *)0x0) {
LAB_ffffffff808dd895:
      iVar2 = -0x758dfff7;
    }
    else {
      iVar2 = FUN_ffffffff809cd170(param_1,param_3);
    }
  }
  else if (param_2 == 0x8010bd32) {
    if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd895;
    iVar2 = FUN_ffffffff809cd230(param_1,param_3);
  }
  else if (param_2 == 0x8018bd30) {
    if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd895;
    iVar2 = FUN_ffffffff809cd0b0(param_1,param_3);
  }
  lVar3 = (long)iVar2;
LAB_ffffffff808dd89c:
  *(long *)(param_5 + 0x408) = lVar3;
  return 0;
}

