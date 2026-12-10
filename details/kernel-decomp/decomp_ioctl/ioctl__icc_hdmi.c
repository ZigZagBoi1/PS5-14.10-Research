// ioctl__icc_hdmi @ ffffffff80d00970  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__icc_hdmi(undefined8 param_1,long param_2,undefined1 *param_3)

{
  code *pcVar1;
  ulong uVar2;
  undefined1 local_818;
  undefined1 local_817;
  undefined2 local_816;
  undefined2 local_810;
  undefined1 local_80c;
  undefined1 local_80a;
  undefined1 local_809 [2017];
  long local_28;
  
  local_28 = __stack_chk_guard;
  if (param_2 == 0xc401c302) {
    bzero(&local_818,0x7f0);
    local_817 = 0x10;
    local_816 = 0x101;
    local_810 = 0x20;
    local_80c = *param_3;
    uVar2 = FUN_ffffffff80c52440(&local_818,&local_818);
    if ((int)uVar2 == 0) {
      uVar2 = uVar2 & 0xffffffff;
      memcpy(param_3 + 1,local_809,0x400);
    }
  }
  else {
    uVar2 = 0x4e;
    if (param_2 == 0x4001c301) {
      bzero(&local_818,0x7f0);
      local_817 = 0x10;
      local_816 = 0x100;
      local_810 = 0x20;
      uVar2 = FUN_ffffffff80c52440(&local_818,&local_818);
      if ((int)uVar2 == 0) {
        *param_3 = local_80a;
      }
    }
  }
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

