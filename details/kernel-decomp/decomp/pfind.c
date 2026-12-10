// pfind @ ffffffff80745030  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long pfind(int param_1)

{
  long lVar1;
  long lVar2;
  
  lVar2 = 0;
  func_0xffffffff80e78770(&allproc_lock,0,0,0);
  lVar1 = *(long *)(_DAT_ffffffff837c9e38 + ((long)param_1 & _DAT_ffffffff837c9e30) * 8);
  if (lVar1 != 0) {
    lVar2 = lVar1;
    do {
      if (*(int *)(lVar2 + 0xbc) == param_1) {
        lVar1 = lVar2 + 0x148;
        mtx_lock_flags(lVar1,0,0,0);
        if (*(int *)(lVar2 + 0xb8) == 0) {
          lVar2 = 0;
          mtx_unlock_flags(lVar1,0,0,0);
        }
        goto LAB_ffffffff807450b7;
      }
      lVar2 = *(long *)(lVar2 + 0xc0);
    } while (lVar2 != 0);
    lVar2 = 0;
  }
LAB_ffffffff807450b7:
  func_0xffffffff80e79700(&allproc_lock,0,0);
  return lVar2;
}

