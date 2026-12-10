// ucred_authid_is_06 @ ffffffff80811730  (PS5 kernel 14.22, Ghidra decompilation)


bool ucred_authid_is_06(long param_1)

{
  return *(long *)(param_1 + 0x58) == 0x4800000000000006;
}

