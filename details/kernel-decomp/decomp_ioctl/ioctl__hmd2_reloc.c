// ioctl__hmd2_reloc @ ffffffff808dd530  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_reloc(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,
                 long param_5)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  iVar2 = FUN_ffffffff80e0c830();
  lVar3 = -0x758dfffc;
  if (param_2 != 0x8008bdf5 || iVar2 != 1) {
    if (param_2 == 0x2000bdf6) {
      iVar2 = FUN_ffffffff8080e570(param_1);
    }
    else if (param_2 == 0x2000bdf7) {
      FUN_ffffffff8080e600(param_1);
      iVar2 = 0;
    }
    else {
      iVar2 = -0x758deffd;
      if (param_2 == 0x8008bdf5) {
        if (param_3 == (undefined8 *)0x0) {
          iVar2 = -0x758dfff7;
        }
        else {
          iVar2 = FUN_ffffffff8080eac0(uVar1,*param_3);
        }
      }
    }
    lVar3 = (long)iVar2;
  }
  *(long *)(param_5 + 0x408) = lVar3;
  return 0;
}

