// ipmicmd_80e2e0c0 @ ffffffff80e2e0c0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80e2e0c0(undefined8 param_1,int param_2,undefined8 *param_3,undefined4 *param_4)

{
  long *plVar1;
  undefined8 uVar2;
  int iVar3;
  long *plVar4;
  int iVar5;
  
  FUN_ffffffff80e78770(&allproc_lock,0,0,0);
  if (allproc == (long *)0x0) {
    FUN_ffffffff80e79700(&allproc_lock,0,0);
    uVar2 = 3;
  }
  else {
    iVar3 = 3;
    iVar5 = -1;
    plVar4 = allproc;
    do {
      plVar1 = plVar4 + 0x29;
      mtx_lock_flags(plVar1,0,0,0);
      if (((int)plVar4[0x17] != 0) && ((int)plVar4[0x8c] == param_2)) {
        if ((*(byte *)((long)plVar4 + 0x464) & 1) != 0) {
          iVar5 = *(int *)((long)plVar4 + 0xbc);
          mtx_unlock_flags(plVar1,0,0,0);
          FUN_ffffffff80e79700(&allproc_lock,0,0);
          goto LAB_ffffffff80e2e1d4;
        }
        if (iVar5 == -1) {
          iVar5 = *(int *)((long)plVar4 + 0xbc);
          iVar3 = 1;
        }
      }
      mtx_unlock_flags(plVar1,0,0);
      plVar4 = (long *)*plVar4;
    } while (plVar4 != (long *)0x0);
    FUN_ffffffff80e79700(&allproc_lock,0,0);
    uVar2 = 3;
    if (iVar3 != 3) {
LAB_ffffffff80e2e1d4:
      uVar2 = FUN_ffffffff80e2d610(iVar5,*param_3);
      if ((int)uVar2 == 0) {
        *param_4 = 0;
        uVar2 = 0;
      }
    }
  }
  return uVar2;
}

