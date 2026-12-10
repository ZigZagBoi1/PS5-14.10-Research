// hv_nptxo_load_area_map @ ffffffff80e43820  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Removing unreachable block (ram,0xffffffff80e438a1) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e438ba) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e43934) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e43912) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e43921) */
/* WARNING: Removing unreachable block (ram,0xffffffff80e43937) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 hv_nptxo_load_area_map(void)

{
  code *pcVar1;
  long lVar2;
  bool bVar3;
  
  lVar2 = ___stack_chk_guard;
  mtx_lock_flags(0xffffffff8402c250,0,0,0);
  LOCK();
  bVar3 = _DAT_ffffffff8402c290 == 0;
  if (bVar3) {
    _DAT_ffffffff8402c290 = 1;
  }
  UNLOCK();
  while (!bVar3) {
    LOCK();
    bVar3 = _DAT_ffffffff8402c290 == 0;
    if (bVar3) {
      _DAT_ffffffff8402c290 = 1;
    }
    UNLOCK();
  }
  vmmcall();
  _DAT_ffffffff8402c298 = 0;
  _DAT_ffffffff8402c290 = 0;
  mtx_unlock_flags(0xffffffff8402c250,0,0,0);
  if (___stack_chk_guard != lVar2) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return 0x2d;
}

