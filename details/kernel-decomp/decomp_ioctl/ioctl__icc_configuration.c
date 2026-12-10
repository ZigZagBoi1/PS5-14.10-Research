// ioctl__icc_configuration @ ffffffff8086cbd0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__icc_configuration
                (undefined8 param_1,long param_2,byte *param_3,undefined8 param_4,undefined8 param_5
                )

{
  short sVar1;
  undefined2 uVar2;
  code *pcVar3;
  ulong uVar4;
  byte bVar5;
  undefined1 local_828;
  undefined1 local_827;
  undefined2 local_826;
  short local_820;
  undefined2 local_81c;
  short local_81a;
  undefined1 local_818 [2016];
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar4 = 0x19;
  if (param_2 < 0x80019206) {
    if (0x40029201 < param_2) {
      if (param_2 < 0x41e0920b) {
        if (param_2 == 0x40029202) {
          uVar4 = FUN_ffffffff8086d3e0(param_3);
          return uVar4;
        }
        if (param_2 == 0x40049216) {
          uVar4 = FUN_ffffffff8086da40(param_3);
          return uVar4;
        }
        if (param_2 == 0x4180920e) {
          bzero(&local_828,0x7f0);
          local_827 = 2;
          local_826 = 0x32;
          local_820 = 0x20;
          uVar4 = FUN_ffffffff80c52440(&local_828,&local_828);
          if ((int)uVar4 == 0) {
            uVar4 = uVar4 & 0xffffffff;
            memcpy(param_3,local_818,0x180);
          }
        }
      }
      else {
        if (param_2 == 0x41e0920b) {
          uVar4 = FUN_ffffffff8086c4f0(0x20,0x1e0);
          return uVar4;
        }
        if (param_2 == 0x47e09215) {
          uVar4 = FUN_ffffffff8086d870(param_3);
          return uVar4;
        }
        if (param_2 == 0x47e49201) {
          uVar4 = FUN_ffffffff8086d340(param_3);
          return uVar4;
        }
      }
      goto switchD_ffffffff8086cc35_caseD_80019207;
    }
    if (0x40019206 < param_2) {
      switch(param_2) {
      case 0x40019207:
        goto switchD_ffffffff8086cc35_caseD_80019208;
      default:
        goto switchD_ffffffff8086cc35_caseD_80019207;
      case 0x40019209:
        uVar4 = FUN_ffffffff8086d590(param_3);
        return uVar4;
      case 0x40019213:
        uVar4 = FUN_ffffffff8086d920(param_3);
        return uVar4;
      case 0x40019217:
        FUN_ffffffff806a4090(&local_828,0,0x7f0);
        if (param_3 != (byte *)0x0) {
          local_827 = 2;
          local_826 = 0x40;
          local_820 = 0x20;
          uVar4 = FUN_ffffffff80c52440(&local_828,&local_828);
          if ((int)uVar4 != 0) goto switchD_ffffffff8086cc35_caseD_80019207;
          *param_3 = (byte)local_81a;
LAB_ffffffff8086d258:
          uVar4 = 0;
          goto switchD_ffffffff8086cc35_caseD_80019207;
        }
      }
      goto LAB_ffffffff8086d25f;
    }
    if (param_2 == 0x20009205) {
      bzero(&local_828,0x7f0);
      local_826 = 3;
    }
    else {
      if (param_2 == 0x2000920c) {
        bzero(&local_828,0x1e0);
        uVar4 = FUN_ffffffff8086c380(0x20,0x1e0,&local_828);
        goto switchD_ffffffff8086cc35_caseD_80019207;
      }
      if (param_2 != 0x20009219) goto switchD_ffffffff8086cc35_caseD_80019207;
      bzero(&local_828,0x7f0);
      local_826 = 0x41;
    }
LAB_ffffffff8086d2e5:
    local_820 = 0x20;
    local_827 = 2;
  }
  else {
    if (param_2 < 0x80029204) {
      switch(param_2) {
      case 0x80019206:
        uVar4 = FUN_ffffffff8086d4f0(param_3,param_5);
        return uVar4;
      default:
        goto switchD_ffffffff8086cc35_caseD_80019207;
      case 0x80019208:
switchD_ffffffff8086cc35_caseD_80019208:
        uVar4 = 0x2d;
        goto switchD_ffffffff8086cc35_caseD_80019207;
      case 0x8001920a:
        uVar4 = FUN_ffffffff8086d620(*param_3);
        return uVar4;
      case 0x8001920d:
        bVar5 = *param_3;
        uVar4 = 0x16;
        if (0x5f < bVar5) goto switchD_ffffffff8086cc35_caseD_80019207;
        bzero(&local_828,0x7f0);
        local_826 = 0x31;
        break;
      case 0x8001920f:
        bVar5 = *param_3;
        uVar4 = 0x16;
        if (2 < bVar5) goto switchD_ffffffff8086cc35_caseD_80019207;
        bzero(&local_828,0x7f0);
        local_826 = 0x33;
        break;
      case 0x80019212:
        uVar4 = FUN_ffffffff8086d7d0(*param_3,param_5);
        return uVar4;
      case 0x80019214:
        uVar4 = FUN_ffffffff8086d9c0(*param_3);
        return uVar4;
      }
      local_81c = CONCAT11(local_81c._1_1_,bVar5);
      goto LAB_ffffffff8086d2e5;
    }
    if (0xc0029202 < param_2) {
      if (param_2 < 0xc404921b) {
        if (param_2 == 0xc0029203) {
          uVar4 = FUN_ffffffff8086d460(param_3);
          return uVar4;
        }
        if (param_2 == 0xc0029210) {
          uVar4 = FUN_ffffffff8086d6a0(param_3);
          return uVar4;
        }
        goto switchD_ffffffff8086cc35_caseD_80019207;
      }
      if (param_2 != 0xc404921b) {
        if (param_2 == 0xc7e69218) {
          uVar4 = FUN_ffffffff8086dae0(param_3);
          return uVar4;
        }
        goto switchD_ffffffff8086cc35_caseD_80019207;
      }
      if (param_3 != (byte *)0x0) {
        sVar1 = *(short *)(param_3 + 2);
        uVar4 = 0x16;
        if ((ushort)(sVar1 - 0x401U) < 0xfc00 || param_3 + 4 == (byte *)0x0)
        goto switchD_ffffffff8086cc35_caseD_80019207;
        uVar2 = *(undefined2 *)param_3;
        bzero(&local_828,0x7f0);
        local_827 = 2;
        local_826 = 0x43;
        local_820 = sVar1 + 0x10;
        local_81c = uVar2;
        local_81a = sVar1;
        uVar4 = FUN_ffffffff80c52440(&local_828,&local_828);
        if ((int)uVar4 != 0) goto switchD_ffffffff8086cc35_caseD_80019207;
        memcpy(param_3 + 4,&local_81a,sVar1);
        goto LAB_ffffffff8086d258;
      }
LAB_ffffffff8086d25f:
      uVar4 = 0x16;
      goto switchD_ffffffff8086cc35_caseD_80019207;
    }
    if (param_2 == 0x80029204) {
      uVar4 = FUN_ffffffff8086c700(param_3);
      return uVar4;
    }
    if (param_2 == 0x80029211) {
      uVar4 = FUN_ffffffff8086d730(param_3);
      return uVar4;
    }
    if (param_2 != 0x8404921a) goto switchD_ffffffff8086cc35_caseD_80019207;
    if (param_3 == (byte *)0x0) goto LAB_ffffffff8086d25f;
    sVar1 = *(short *)(param_3 + 2);
    uVar4 = 0x16;
    if ((ushort)(sVar1 - 0x401U) < 0xfc00 || param_3 + 4 == (byte *)0x0)
    goto switchD_ffffffff8086cc35_caseD_80019207;
    uVar2 = *(undefined2 *)param_3;
    bzero(&local_828,0x7f0);
    local_827 = 2;
    local_826 = 0x42;
    local_820 = sVar1 + 0x10;
    local_81c = uVar2;
    local_81a = sVar1;
    memcpy(local_818,param_3 + 4,sVar1);
  }
  uVar4 = FUN_ffffffff80c52440(&local_828,&local_828);
switchD_ffffffff8086cc35_caseD_80019207:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar4;
}

