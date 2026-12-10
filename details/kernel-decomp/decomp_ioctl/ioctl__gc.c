// ioctl__gc @ ffffffff809300a0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4
ioctl__gc(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,long param_5)

{
  int *piVar1;
  undefined4 uVar2;
  int iVar3;
  undefined4 uVar4;
  long lVar5;
  
  iVar3 = ref_enter_gc_driver(*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),3);
  uVar4 = 1;
  if (iVar3 == 0) {
    uVar4 = ref_gc_ioctl_internal(param_2,param_3,param_5);
    uVar2 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
    mtx_lock_flags(&DAT_ffffffff83bc1c20,0,0,0);
    lVar5 = FUN_ffffffff8053ddd0(uVar2);
    if (lVar5 != 0) {
      piVar1 = (int *)(lVar5 + 0x5c4);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 == 0) {
        *(undefined4 *)(lVar5 + 0x5c0) = 0;
      }
      wakeup(lVar5 + 0x5c0);
    }
    mtx_unlock_flags(&DAT_ffffffff83bc1c20,0,0,0);
  }
  return uVar4;
}

