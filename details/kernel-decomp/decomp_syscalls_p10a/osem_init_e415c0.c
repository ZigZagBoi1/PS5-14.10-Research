// osem_init_e415c0 @ ffffffff80e415c0  (PS5 kernel 14.22, Ghidra decompilation)


void osem_init_e415c0(long param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  *(undefined4 *)(param_1 + 0x40) = param_3;
  *(undefined4 *)(param_1 + 0x48) = param_3;
  *(undefined4 *)(param_1 + 0x4c) = param_4;
  _mtx_init(param_1 + 0x18,"osem mtx",0,0);
  cv_init(param_1 + 0x20,"osem cv");
  *(undefined8 *)(param_1 + 0x30) = 0;
  *(long *)(param_1 + 0x38) = param_1 + 0x30;
  *(undefined4 *)(param_1 + 0x50) = 0;
  *(undefined4 *)(param_1 + 0x44) = param_2;
  return;
}

