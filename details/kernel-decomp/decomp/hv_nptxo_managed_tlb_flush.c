// hv_nptxo_managed_tlb_flush @ ffffffff80e43cb0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Removing unreachable block (ram,0xffffffff80e43cc0) */

int hv_nptxo_managed_tlb_flush(long param_1)

{
  int iVar1;
  int iVar2;
  
  vmmcall();
  iVar2 = 0;
  LOCK();
  iVar1 = *(int *)(param_1 + 4);
  if (iVar1 == 0) {
    *(int *)(param_1 + 4) = 0x2c;
  }
  else {
    iVar2 = iVar1;
  }
  UNLOCK();
  return iVar2;
}

