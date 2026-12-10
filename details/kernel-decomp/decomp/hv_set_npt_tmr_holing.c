// hv_set_npt_tmr_holing @ ffffffff80e42fb0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Removing unreachable block (ram,0xffffffff80e43087) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e43090) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e4309c) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e430ab) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e430e1) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 hv_set_npt_tmr_holing(void)

{
  code *pcVar1;
  long lVar2;
  uint uVar3;
  bool bVar4;
  
  uVar3 = _DAT_ffffffff8402c240;
  lVar2 = ___stack_chk_guard;
  if ((_DAT_ffffffff8402c240 & 0x10000) == 0) {
    LOCK();
    bVar4 = _DAT_ffffffff8402c290 == 0;
    if (bVar4) {
      _DAT_ffffffff8402c290 = 1;
    }
    UNLOCK();
    while (!bVar4) {
      LOCK();
      bVar4 = _DAT_ffffffff8402c290 == 0;
      if (bVar4) {
        _DAT_ffffffff8402c290 = 1;
      }
      UNLOCK();
    }
  }
  else {
    mtx_lock_flags(0xffffffff8402c250,0,0,0);
    LOCK();
    bVar4 = _DAT_ffffffff8402c290 == 0;
    if (bVar4) {
      _DAT_ffffffff8402c290 = 1;
    }
    UNLOCK();
    while (!bVar4) {
      LOCK();
      bVar4 = _DAT_ffffffff8402c290 == 0;
      if (bVar4) {
        _DAT_ffffffff8402c290 = 1;
      }
      UNLOCK();
    }
  }
  vmmcall();
  _DAT_ffffffff8402c298 = 0;
  _DAT_ffffffff8402c290 = 0;
  if ((uVar3 & 0x10000) != 0) {
    mtx_unlock_flags(0xffffffff8402c250,0,0,0);
  }
  if (___stack_chk_guard != lVar2) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return 0x14;
}

