// susp_4c67c0 @ ffffffff804c67c0  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/kern_suspend.c (inferred from neighbours) */

void susp_4c67c0(long param_1,undefined8 param_2)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  undefined8 local_70;
  undefined8 **local_68;
  undefined4 local_60;
  long local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  undefined8 *local_38;
  undefined8 local_30;
  long local_28;
  
  local_28 = __stack_chk_guard;
  lVar1 = *(long *)(param_1 + 0x558);
  if (lVar1 != 0) {
    local_38 = &local_70;
    local_68 = &local_38;
    local_60 = 1;
    local_50 = 8;
    local_30 = 8;
    local_48 = 0x100000001;
    local_40 = *(undefined8 *)(param_1 + 0x10);
    *(int *)(param_1 + 0x358) = *(int *)(param_1 + 0x358) + 1;
    local_70 = param_2;
    local_58 = lVar1;
    if ((*(byte *)(param_1 + 0xb3) & 0x10) == 0) {
      faultin(param_1);
    }
    mtx_unlock_flags(param_1 + 0x148,0,0,0);
    proc_rwmem_safe(param_1,&local_68);
    mtx_lock_flags(param_1 + 0x148,0,0,0);
    iVar3 = *(int *)(param_1 + 0x358) + -1;
    *(int *)(param_1 + 0x358) = iVar3;
    if ((iVar3 == 0 & *(byte *)(param_1 + 0xb1) >> 5) == 1) {
      wakeup(param_1 + 0x358);
    }
  }
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return;
}

