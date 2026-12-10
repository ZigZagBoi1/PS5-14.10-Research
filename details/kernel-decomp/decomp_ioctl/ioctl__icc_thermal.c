// ioctl__icc_thermal @ ffffffff808791a0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__icc_thermal(undefined8 param_1,long param_2,undefined1 *param_3)

{
  code *pcVar1;
  undefined8 uVar2;
  undefined1 local_810;
  undefined1 local_80f;
  undefined2 local_80e;
  undefined2 local_808;
  undefined1 local_802;
  long local_20;
  
  local_20 = __stack_chk_guard;
  if (param_2 == 0x40019003) {
    FUN_ffffffff806a4090(&local_810,0,0x7f0);
    if (param_3 == (undefined1 *)0x0) {
      uVar2 = 0x16;
    }
    else {
      local_80f = 0xb;
      local_80e = 6;
      local_808 = 0x20;
      uVar2 = FUN_ffffffff80c52440(&local_810,&local_810);
      if ((int)uVar2 == 0) {
        *param_3 = local_802;
        uVar2 = 0;
      }
    }
  }
  else {
    if (param_2 == 0xc0169002) {
      uVar2 = FUN_ffffffff80878950(param_3);
      return uVar2;
    }
    uVar2 = 0x4e;
    if (param_2 == 0xc0169001) {
      uVar2 = FUN_ffffffff808792a0(param_3);
      return uVar2;
    }
  }
  if (__stack_chk_guard != local_20) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

