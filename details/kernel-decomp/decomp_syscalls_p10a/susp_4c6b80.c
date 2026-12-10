// susp_4c6b80 @ ffffffff804c6b80  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/kern_suspend.c (inferred from neighbours) */

void susp_4c6b80(undefined *param_1)

{
  int iVar1;
  ulong uVar2;
  undefined8 uVar3;
  
  if (DAT_ffffffff82f98a38 != 0) {
    uVar2 = FUN_ffffffff806a3a30();
    printf("[BOOT TIME] %9s: %7ld msec: %s","kernel",uVar2 / 1000,
           PTR_s_not_suspend_mode_ffffffff81cd5a08);
    uVar3 = strlen("resume device_tree");
    iVar1 = strncmp(param_1,"resume device_tree",uVar3);
    if (iVar1 == 0) {
      printf(&DAT_ffffffff8156fff9);
    }
    else {
      uVar2 = rdtsc();
      uVar2 = cputick2usec(((uVar2 & 0xffffffff) - DAT_ffffffff82f98a38) +
                           (uVar2 & 0xffffffff00000000));
      printf("(%ldmsec) done\n",uVar2 / 1000);
    }
  }
  PTR_s_not_suspend_mode_ffffffff81cd5a08 = param_1;
  uVar3 = strlen("not suspend mode");
  iVar1 = strncmp(param_1,"not suspend mode",uVar3);
  if (iVar1 == 0) {
    DAT_ffffffff82f98a38 = 0;
  }
  else {
    DAT_ffffffff82f98a38 = rdtsc();
  }
  mtx_lock_flags(&DAT_ffffffff82f989f8,0,0,0);
  if (DAT_ffffffff82f98a00 == 1) {
    DAT_ffffffff82f98a0c = DAT_ffffffff82f98a08;
    DAT_ffffffff82f98a08 = 0;
    DAT_ffffffff82f98a34 = DAT_ffffffff82f98a30;
    DAT_ffffffff82f98a30 = 0x5a;
    DAT_ffffffff82f98a04 = 1;
    DAT_ffffffff82f98a28 = param_1;
  }
  else if (DAT_ffffffff82f98a00 == 2) {
    DAT_ffffffff82f98a30 = 0x5a;
    DAT_ffffffff82f98a20 = param_1;
    wakeup(&DAT_ffffffff82f98a00);
  }
  mtx_unlock_flags(&DAT_ffffffff82f989f8,0,0,0);
  return;
}

