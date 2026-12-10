// ipmi_acquire_kid @ ffffffff80817270  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmi_acquire_kid(undefined4 param_1,undefined4 param_2,undefined8 *param_3,int param_4)

{
  code *pcVar1;
  int *piVar2;
  undefined8 uVar3;
  long *in_GS_OFFSET;
  undefined8 local_38;
  long local_30;
  
  local_30 = __stack_chk_guard;
  if (param_4 == 0x3ffffff) {
    param_4 = *(int *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc);
  }
  piVar2 = (int *)id_wlock(DAT_ffffffff8277e210,param_1,param_2,&local_38);
  uVar3 = 2;
  if (piVar2 != (int *)0x0) {
    if ((piVar2[1] == 1) || ((param_4 != 0x7ffffff && (param_4 != piVar2[4])))) {
      id_unlock(local_38);
    }
    else {
      *piVar2 = *piVar2 + 1;
      id_unlock(local_38);
      uVar3 = 0;
      if (param_3 != (undefined8 *)0x0) {
        *param_3 = piVar2;
      }
    }
  }
  if (__stack_chk_guard != local_30) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

