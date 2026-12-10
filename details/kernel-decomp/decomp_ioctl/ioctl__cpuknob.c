// ioctl__cpuknob @ ffffffff808a4f10  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__cpuknob(long param_1,long param_2,int *param_3,undefined8 param_4,long param_5)

{
  long lVar1;
  long lVar2;
  int iVar3;
  undefined8 uVar4;
  
  lVar2 = *(long *)(param_1 + 0xa8);
  iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar3 == 0) {
    uVar4 = 1;
  }
  else {
    uVar4 = 0x16;
    if (param_2 == 0x8004af02) {
      if (*param_3 == 0) {
        uVar4 = 0;
      }
      else {
        printf("Error: unsupport KNOB_BC\n");
        uVar4 = 0x16;
      }
    }
    else if (param_2 == 0x4004af01) {
      lVar1 = lVar2 + 0x20;
      mtx_lock_flags(lVar1,0,0,0);
      iVar3 = *(int *)(lVar2 + 0x68);
      mtx_unlock_flags(lVar1,0,0,0);
      uVar4 = 0;
      *param_3 = iVar3;
    }
  }
  return uVar4;
}

