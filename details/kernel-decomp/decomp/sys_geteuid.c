// sys_geteuid @ ffffffff804b0cd0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 sys_geteuid(long param_1)

{
  *(ulong *)(param_1 + 0x408) = (ulong)*(uint *)(*(long *)(param_1 + 0x140) + 4);
  return 0;
}

