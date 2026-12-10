// app_c08340 @ ffffffff80c08340  (PS5 kernel 14.22, Ghidra decompilation)


void app_c08340(long param_1)

{
  int *piVar1;
  
  if (*(long *)(param_1 + 0x578) == 0) {
    return;
  }
  sx_xlock(&DAT_ffffffff83dedfd0,0,0,0);
  if (*(long *)(param_1 + 0x578) != 0) {
    piVar1 = (int *)(*(long *)(param_1 + 0x578) + 0x148);
    *piVar1 = *piVar1 + -1;
  }
  sx_xunlock(&DAT_ffffffff83dedfd0,0,0);
  return;
}

