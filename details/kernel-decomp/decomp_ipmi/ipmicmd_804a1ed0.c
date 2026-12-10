// ipmicmd_804a1ed0 @ ffffffff804a1ed0  (PS5 kernel 14.22, Ghidra decompilation)


uint ipmicmd_804a1ed0(long param_1,undefined4 param_2,undefined4 *param_3)

{
  uint uVar1;
  
  uVar1 = FUN_ffffffff804a08b0(param_2,*(undefined8 *)(param_1 + 8),1);
  *param_3 = 0;
  if ((uVar1 & 0xffffffef) != 0) {
    uVar1 = 2;
  }
  return uVar1;
}

