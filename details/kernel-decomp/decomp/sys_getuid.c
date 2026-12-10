// sys_getuid @ ffffffff804b0cb0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 sys_getuid(long param_1)

{
  *(ulong *)(param_1 + 0x408) = (ulong)*(uint *)(*(long *)(param_1 + 0x140) + 8);
  return 0;
}

