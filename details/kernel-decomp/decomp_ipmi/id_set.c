// id_set @ ffffffff805a29d0  (PS5 kernel 14.22, Ghidra decompilation)


void id_set(long param_1,undefined2 param_2,undefined8 param_3,undefined8 param_4)

{
  *(undefined2 *)(param_1 + 0x20) = param_2;
  *(undefined8 *)(param_1 + 0x10) = param_3;
  *(undefined8 *)(param_1 + 8) = param_4;
  *(undefined2 *)(param_1 + 0x22) = 0;
  return;
}

