// ipmi_copyin_params @ ffffffff809edfd0  (PS5 kernel 14.22, Ghidra decompilation)


void ipmi_copyin_params(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *in_GS_OFFSET;
  
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
  copyin(param_1,param_2,param_3);
  return;
}

