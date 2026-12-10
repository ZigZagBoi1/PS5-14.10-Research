// ioctl__hmd2_gaze @ ffffffff808ddc60  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_gaze(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5
                )

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  iVar2 = FUN_ffffffff80e0c830();
  if (iVar2 == 1) {
    lVar3 = -0x758dfffc;
    iVar2 = -0x758deffd;
    if (param_2 < 0x8010bd94) {
      if (param_2 == 0x8001bd95) goto LAB_ffffffff808ddd60;
      lVar4 = 0x8008bd92;
    }
    else {
      if (param_2 == 0x8010bd94) goto LAB_ffffffff808ddd60;
      lVar4 = 0x8020bd93;
    }
    if (param_2 == lVar4) goto LAB_ffffffff808ddd60;
  }
  else {
    iVar2 = -0x758deffd;
    if (param_2 < 0x8010bd94) {
      if (param_2 == 0x8001bd95) {
        if (param_3 == (undefined8 *)0x0) {
LAB_ffffffff808ddd58:
          iVar2 = -0x758dfff7;
        }
        else {
          iVar2 = FUN_ffffffff80bd7030(*(undefined1 *)param_3);
        }
      }
      else if (param_2 == 0x8008bd92) {
        if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808ddd58;
        iVar2 = FUN_ffffffff80bd6cb0(*param_3);
      }
    }
    else if (param_2 == 0x8010bd94) {
      if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808ddd58;
      iVar2 = FUN_ffffffff80bd6d90(uVar1,*(undefined4 *)param_3,param_3[1]);
    }
    else if (param_2 == 0x8020bd93) {
      if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808ddd58;
      iVar2 = FUN_ffffffff80bd6e60
                        (uVar1,*(undefined4 *)param_3,param_3[1],*(undefined4 *)(param_3 + 2),
                         param_3[3]);
    }
  }
  lVar3 = (long)iVar2;
LAB_ffffffff808ddd60:
  *(long *)(param_5 + 0x408) = lVar3;
  return 0;
}

