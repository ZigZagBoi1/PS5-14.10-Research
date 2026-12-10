// jailed @ ffffffff80e158e0  (PS5 kernel 14.22, Ghidra decompilation)


bool jailed(long param_1)

{
  return *(undefined **)(param_1 + 0x30) != &prison0;
}

