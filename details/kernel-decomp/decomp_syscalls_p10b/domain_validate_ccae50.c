// domain_validate_ccae50 @ ffffffff80ccae50  (PS5 kernel 14.22, Ghidra decompilation)


int domain_validate_ccae50(long param_1)

{
  int iVar1;
  
  iVar1 = -1;
  if ((ulong)*(uint *)(param_1 + 4) < 6) {
    iVar1 = -(uint)(*(int *)(param_1 + 8) !=
                   *(int *)(&DAT_ffffffff81b12c50 + (ulong)*(uint *)(param_1 + 4) * 4));
  }
  return iVar1;
}

