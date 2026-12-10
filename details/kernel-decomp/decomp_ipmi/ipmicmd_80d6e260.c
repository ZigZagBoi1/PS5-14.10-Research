// ipmicmd_80d6e260 @ ffffffff80d6e260  (PS5 kernel 14.22, Ghidra decompilation)


void ipmicmd_80d6e260(undefined8 param_1,undefined8 param_2,undefined4 *param_3,undefined8 param_4)

{
  code *pcVar1;
  undefined4 local_1c;
  long local_18;
  
  local_18 = __stack_chk_guard;
  local_1c = 0;
  FUN_ffffffff80d6dc90
            (param_1,param_2,*param_3,*(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4),
             &local_1c,param_4,0x254);
  if (__stack_chk_guard != local_18) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}

