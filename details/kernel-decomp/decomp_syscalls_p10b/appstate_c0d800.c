// appstate_c0d800 @ ffffffff80c0d800  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 appstate_c0d800(long param_1,undefined4 *param_2)

{
  undefined8 uVar1;
  
  uVar1 = 2;
  if (((param_1 != 0) && (*(long *)(param_1 + 0x580) != 0)) &&
     (uVar1 = 0, param_2 != (undefined4 *)0x0)) {
    *param_2 = *(undefined4 *)(*(long *)(param_1 + 0x580) + 0xb4);
  }
  return uVar1;
}

