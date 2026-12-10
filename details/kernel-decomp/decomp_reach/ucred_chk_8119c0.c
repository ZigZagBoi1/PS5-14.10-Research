// ucred_chk_8119c0 @ ffffffff808119c0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ucred_chk_8119c0(long param_1)

{
  ulong uVar1;
  
  uVar1 = *(long *)(param_1 + 0x58) + 0xb7ffffffeffffffc;
  if (((uVar1 < 0x10) && ((0xe001UL >> (uVar1 & 0x3f) & 1) != 0)) ||
     (*(long *)(param_1 + 0x58) == 0x4800000000001010)) {
    return 1;
  }
  return 0;
}

