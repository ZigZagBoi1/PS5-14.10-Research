// ioctl__hmd2_track @ ffffffff808dd640  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_track(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,
                 long param_5)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  iVar2 = FUN_ffffffff80e0c830();
  if (iVar2 == 1) {
    iVar2 = -0x758deffd;
    if (0x8008bcc8 < param_2) {
      lVar3 = -0x758dfffc;
      if ((param_2 == 0x8008bcc9) || (param_2 == 0x8010bcca)) goto LAB_ffffffff808dd71c;
      goto LAB_ffffffff808dd719;
    }
LAB_ffffffff808dd6ae:
    iVar2 = -0x758deffd;
    if (param_2 == 0x2000bccb) {
      iVar2 = FUN_ffffffff80beeb60(param_1);
    }
    else if (param_2 == 0x2000bccc) {
      FUN_ffffffff80beebf0(param_1);
      iVar2 = 0;
    }
  }
  else {
    iVar2 = -0x758deffd;
    if (param_2 < 0x8008bcc9) goto LAB_ffffffff808dd6ae;
    if (param_2 == 0x8010bcca) {
      if (param_3 == (undefined8 *)0x0) {
LAB_ffffffff808dd714:
        iVar2 = -0x758dfff7;
      }
      else {
        iVar2 = FUN_ffffffff80bef1b0(uVar1,*(undefined4 *)param_3,param_3[1]);
      }
    }
    else if (param_2 == 0x8008bcc9) {
      if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd714;
      iVar2 = FUN_ffffffff80bef070(uVar1,*param_3);
    }
  }
LAB_ffffffff808dd719:
  lVar3 = (long)iVar2;
LAB_ffffffff808dd71c:
  *(long *)(param_5 + 0x408) = lVar3;
  return 0;
}

