// ipmicmd_80c7f950 @ ffffffff80c7f950  (PS5 kernel 14.22, Ghidra decompilation)


uint ipmicmd_80c7f950(long param_1,undefined4 param_2,undefined4 *param_3)

{
  uint uVar1;
  
  uVar1 = FUN_ffffffff80c7dee0(param_2,*(undefined8 *)(param_1 + 8),1);
  *param_3 = 0;
  if ((uVar1 & 0xffffffef) != 0) {
    uVar1 = 2;
  }
  return uVar1;
}

