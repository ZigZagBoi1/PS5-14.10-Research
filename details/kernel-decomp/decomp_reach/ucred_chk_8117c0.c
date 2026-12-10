// ucred_chk_8117c0 @ ffffffff808117c0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ucred_chk_8117c0(long param_1)

{
  long lVar1;
  undefined8 uVar2;
  
  lVar1 = *(long *)(param_1 + 0x58);
  uVar2 = 1;
  if (((lVar1 != 0x4800000000000022) && (lVar1 != 0x480000000000002e)) &&
     (lVar1 != 0x480000000000101f)) {
    uVar2 = 0;
  }
  return uVar2;
}

