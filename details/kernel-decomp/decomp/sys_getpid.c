// sys_getpid @ ffffffff804b0a30  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 sys_getpid(long param_1)

{
  *(long *)(param_1 + 0x408) = (long)*(int *)(*(long *)(param_1 + 8) + 0xbc);
  return 0;
}

