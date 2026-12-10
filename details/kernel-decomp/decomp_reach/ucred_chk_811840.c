// ucred_chk_811840 @ ffffffff80811840  (PS5 kernel 14.22, Ghidra decompilation)


bool ucred_chk_811840(long param_1)

{
  return *(long *)(param_1 + 0x58) == 0x4800000000000010;
}

