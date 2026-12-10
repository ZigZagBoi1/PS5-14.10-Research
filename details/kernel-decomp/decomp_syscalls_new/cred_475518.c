// cred_475518 @ ffffffff80475518  (PS5 kernel 14.22, Ghidra decompilation)


bool cred_475518(long param_1)

{
  return *(long *)(param_1 + 0x58) == 0x4800000000010003;
}

