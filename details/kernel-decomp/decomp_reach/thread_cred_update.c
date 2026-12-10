// thread_cred_update @ ffffffff80dbbf50  (PS5 kernel 14.22, Ghidra decompilation)


void thread_cred_update(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  
  lVar1 = *(long *)(param_1 + 8);
  mtx_lock_flags(lVar1 + 0x148,0,0,0);
  lVar4 = *(long *)(param_1 + 0x140);
  lVar3 = 0;
  if (lVar4 != *(long *)(lVar1 + 0x40)) {
    uVar2 = crhold();
    *(undefined8 *)(param_1 + 0x140) = uVar2;
    lVar3 = lVar4;
  }
  lVar4 = *(long *)(param_1 + 0x148);
  if (lVar4 == *(long *)(lVar1 + 0x60)) {
    lVar4 = 0;
  }
  else {
    uVar2 = FUN_ffffffff806ab150();
    *(undefined8 *)(param_1 + 0x148) = uVar2;
  }
  *(undefined4 *)(param_1 + 0x418) = *(undefined4 *)(lVar1 + 0x20c);
  mtx_unlock_flags(lVar1 + 0x148,0,0,0);
  if (lVar3 != 0) {
    crfree(lVar3);
  }
  if (lVar4 == 0) {
    return;
  }
  maybe_lim_free(lVar4);
  return;
}

