// vq_copyout_ce26e0 @ ffffffff80ce26e0  (PS5 kernel 14.22, Ghidra decompilation)


void vq_copyout_ce26e0(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *in_GS_OFFSET;
  
  copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
  copyout(param_1,param_2,param_3);
  return;
}

