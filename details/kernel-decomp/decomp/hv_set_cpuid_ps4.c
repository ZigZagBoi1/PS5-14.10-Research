// hv_set_cpuid_ps4 @ ffffffff80e42a30  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 hv_set_cpuid_ps4(void)

{
  vmmcall();
  return 4;
}

