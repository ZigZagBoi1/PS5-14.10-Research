// ioctl__sc_fw_update @ ffffffff804c2910  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4 ioctl__sc_fw_update(long param_1,long param_2,undefined1 *param_3)

{
  long lVar1;
  long lVar2;
  undefined4 uVar3;
  
  lVar2 = *(long *)(param_1 + 0xa8);
  lVar1 = lVar2 + 8;
  sx_xlock(lVar1,0,0,0);
  if (param_2 == 0xc0014403) {
    uVar3 = FUN_ffffffff804c2bd0(*param_3);
  }
  else if (param_2 == 0xc0104402) {
    uVar3 = FUN_ffffffff804c2a90
                      (*param_3,*(undefined2 *)(param_3 + 2),*(undefined4 *)(param_3 + 4),
                       *(undefined8 *)(param_3 + 8));
  }
  else {
    uVar3 = 0x16;
    if (param_2 == 0xc0084401) {
      uVar3 = FUN_ffffffff804c29c0(lVar2,*param_3,*(undefined4 *)(param_3 + 4));
    }
  }
  sx_xunlock(lVar1,0,0);
  return uVar3;
}

