// id_unlock @ ffffffff805a2aa0  (PS5 kernel 14.22, Ghidra decompilation)


void id_unlock(long *param_1)

{
  ulong *in_GS_OFFSET;
  
  if ((*(ulong *)(*param_1 + 0x18) & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    FUN_ffffffff80e798b0();
    return;
  }
  FUN_ffffffff80e79700(*param_1,0,0);
  return;
}

