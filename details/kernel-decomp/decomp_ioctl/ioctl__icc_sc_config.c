// ioctl__icc_sc_config @ ffffffff80b7ef60  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__icc_sc_config(undefined8 param_1,long param_2,undefined1 *param_3)

{
  undefined1 uVar1;
  code *pcVar2;
  undefined8 uVar3;
  undefined1 local_818;
  undefined1 local_817;
  undefined2 local_816;
  undefined2 local_810;
  undefined1 local_808;
  long local_28;
  
  local_28 = __stack_chk_guard;
  uVar3 = 0x19;
  if (param_2 == 0xc0019b01) {
    if (param_3 == (undefined1 *)0x0) {
      uVar3 = 0x16;
    }
    else {
      uVar1 = *param_3;
      bzero(&local_818,0x7f0);
      local_817 = 0x8e;
      local_816 = 1;
      local_810 = 0x20;
      local_808 = uVar1;
      uVar3 = FUN_ffffffff80c52440(&local_818,&local_818);
    }
  }
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar3;
}

