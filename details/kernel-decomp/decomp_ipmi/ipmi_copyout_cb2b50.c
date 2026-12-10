// ipmi_copyout_cb2b50 @ ffffffff80cb2b50  (PS5 kernel 14.22, Ghidra decompilation)


void ipmi_copyout_cb2b50(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *in_GS_OFFSET;
  
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
  copyout(param_1,param_2,param_3);
  return;
}

