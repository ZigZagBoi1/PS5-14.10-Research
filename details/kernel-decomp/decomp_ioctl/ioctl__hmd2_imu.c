// ioctl__hmd2_imu @ ffffffff808dd0b0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_imu(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  undefined4 uVar1;
  undefined4 uVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  uVar2 = *(undefined4 *)(*(long *)(param_5 + 8) + 0x5d4);
  iVar3 = FUN_ffffffff80e0c830();
  if (iVar3 == 1) {
    lVar4 = -0x758dfffc;
    iVar3 = -0x758deffd;
    if (param_2 < 0x8008bc6d) {
      if (param_2 < 0x8004bc6e) {
        if (param_2 - 0x2000bc66U < 2) goto LAB_ffffffff808dd369;
        if (param_2 == 0x8004bc69) goto LAB_ffffffff808dd2f0;
      }
      else {
        if (param_2 == 0x8004bc6e) goto LAB_ffffffff808dd369;
        if (param_2 == 0x8008bc65) {
LAB_ffffffff808dd2e1:
          if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
          iVar3 = FUN_ffffffff80e0a420(*param_3);
        }
        else if (param_2 == 0x8008bc68) goto LAB_ffffffff808dd233;
      }
    }
    else {
      if (param_2 < 0x8010bc6c) {
        if (param_2 == 0x8008bc6d) goto LAB_ffffffff808dd369;
        lVar5 = 0x8010bc6b;
      }
      else {
        if (param_2 == 0x8010bc6c) {
LAB_ffffffff808dd305:
          if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
          iVar3 = FUN_ffffffff80e0a550(uVar1,*param_3,param_3[1]);
          goto LAB_ffffffff808dd366;
        }
        if (param_2 == 0x8020bc6a) goto LAB_ffffffff808dd369;
        lVar5 = 0x8020bc6f;
      }
      if (param_2 == lVar5) goto LAB_ffffffff808dd369;
    }
  }
  else {
    iVar3 = -0x758deffd;
    if (param_2 < 0x8008bc68) {
      if (param_2 < 0x8004bc69) {
        if (param_2 == 0x2000bc66) {
          iVar3 = FUN_ffffffff80e09870();
        }
        else if (param_2 == 0x2000bc67) {
          iVar3 = FUN_ffffffff80e098f0();
        }
      }
      else if (param_2 == 0x8004bc69) {
LAB_ffffffff808dd2f0:
        if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
        iVar3 = FUN_ffffffff80e096b0(uVar1,*(undefined4 *)param_3,uVar2);
      }
      else if (param_2 == 0x8004bc6e) {
        if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
        iVar3 = FUN_ffffffff80e097c0(uVar1,*(undefined4 *)param_3);
      }
      else if (param_2 == 0x8008bc65) goto LAB_ffffffff808dd2e1;
    }
    else if (param_2 < 0x8010bc6c) {
      if (param_2 == 0x8008bc68) {
LAB_ffffffff808dd233:
        if (param_3 == (undefined8 *)0x0) {
LAB_ffffffff808dd361:
          iVar3 = -0x758dfff7;
        }
        else {
          iVar3 = FUN_ffffffff80e093b0
                            (uVar1,*(undefined4 *)param_3,*(undefined1 *)((long)param_3 + 4));
        }
      }
      else if (param_2 == 0x8008bc6d) {
        if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
        iVar3 = FUN_ffffffff80e0d9b0(*param_3);
      }
      else if (param_2 == 0x8010bc6b) {
        if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
        iVar3 = FUN_ffffffff80e09950(uVar1,*(undefined4 *)param_3,param_3[1]);
      }
    }
    else {
      if (param_2 == 0x8010bc6c) goto LAB_ffffffff808dd305;
      if (param_2 == 0x8020bc6f) {
        if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
        iVar3 = FUN_ffffffff80e09dc0
                          (uVar1,*(undefined4 *)param_3,param_3[1],*(undefined4 *)(param_3 + 2),
                           param_3[3]);
      }
      else if (param_2 == 0x8020bc6a) {
        if (param_3 == (undefined8 *)0x0) goto LAB_ffffffff808dd361;
        iVar3 = FUN_ffffffff80e09a50
                          (uVar1,*(undefined4 *)param_3,param_3[1],*(undefined4 *)(param_3 + 2),
                           param_3[3]);
      }
    }
  }
LAB_ffffffff808dd366:
  lVar4 = (long)iVar3;
LAB_ffffffff808dd369:
  *(long *)(param_5 + 0x408) = lVar4;
  return 0;
}

