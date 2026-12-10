// ipmi_e2cfd0 @ ffffffff80e2cfd0  (PS5 kernel 14.22, Ghidra decompilation)


void ipmi_e2cfd0(undefined8 param_1,undefined8 param_2)

{
  undefined8 *in_GS_OFFSET;
  
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
  copyout(param_1,param_2,4);
  return;
}

