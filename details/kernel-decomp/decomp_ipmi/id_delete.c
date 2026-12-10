// id_delete @ ffffffff805a2a20  (PS5 kernel 14.22, Ghidra decompilation)


void id_delete(long param_1,uint param_2,long param_3)

{
  mtx_lock_flags(param_1 + 0x218,0,0,0);
  *(undefined2 *)(param_3 + 0x26) = 1;
  *(undefined2 *)(param_3 + 0x24) = *(undefined2 *)(param_1 + 0x224);
  *(uint *)(param_1 + 0x224) = param_2 & 0x1fff;
  *(int *)(param_1 + 0x22c) = *(int *)(param_1 + 0x22c) + -1;
  *(short *)(param_3 + 0x28) = *(short *)(param_3 + 0x28) + 1;
  mtx_unlock_flags(param_1 + 0x218,0,0,0);
  *(undefined8 *)(param_3 + 0x10) = 0;
  return;
}

