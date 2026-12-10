// ioctl__icc_crash_report @ ffffffff80bd62d0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__icc_crash_report(undefined8 param_1,long param_2,undefined1 *param_3)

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
  if (param_2 == 0x2000c102) {
    bzero(&local_818,0x7f0);
    local_817 = 0x14;
    local_816 = 1;
    local_810 = 0x20;
    uVar2 = FUN_ffffffff80c52440(&local_818,&local_818);
  }
  else if (param_2 == 0xc401c103) {
    bzero(&local_818,0x7f0);
    local_817 = 0x14;
    local_816 = 2;
    local_810 = 0x20;
    local_80c = *param_3;
    uVar2 = FUN_ffffffff80c52440(&local_818,&local_818);
    if ((int)uVar2 == 0) {
      uVar2 = uVar2 & 0xffffffff;
      memcpy(param_3 + 1,local_809,0x400);
    }
  }
  else {
    uVar2 = 0x19;
    if (param_2 == 0x4001c101) {
      bzero(&local_818,0x7f0);
      local_817 = 0x14;
      local_816 = 0;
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

