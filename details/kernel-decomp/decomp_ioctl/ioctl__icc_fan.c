// ioctl__icc_fan @ ffffffff80ee27a0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__icc_fan(undefined8 param_1,long param_2,undefined1 *param_3)

{
  undefined8 uVar1;
  
  if (param_2 < 0xc0068f0b) {
    if (param_2 < 0xc0048f04) {
      if (param_2 == 0x80018f0a) {
        uVar1 = icc_fan_change_servo_pattern(*param_3);
        return uVar1;
      }
      if (param_2 == 0xc0048f03) {
        uVar1 = FUN_ffffffff80ee29f0(param_3);
        return uVar1;
      }
    }
    else {
      if (param_2 == 0xc0048f04) {
        uVar1 = FUN_ffffffff80ee2a80(param_3);
        return uVar1;
      }
      if (param_2 == 0xc0068f05) {
        uVar1 = FUN_ffffffff80ee2b20(param_3);
        return uVar1;
      }
      if (param_2 == 0xc0068f06) {
        uVar1 = icc_fan_get_fan_manual_duty(param_3);
        return uVar1;
      }
    }
  }
  else if (param_2 < 0xc0168f01) {
    if (param_2 == 0xc0068f0b) {
      uVar1 = FUN_ffffffff80ee2170(param_3);
      return uVar1;
    }
    if (param_2 == 0xc0148f02) {
      uVar1 = FUN_ffffffff80ee2960(param_3);
      return uVar1;
    }
    if (param_2 == 0xc0148f09) {
      uVar1 = FUN_ffffffff80ee2d40(param_3);
      return uVar1;
    }
  }
  else {
    if (param_2 == 0xc01c8f08) {
      uVar1 = FUN_ffffffff80ee2c80(param_3);
      return uVar1;
    }
    if (param_2 == 0xc01c8f07) {
      uVar1 = FUN_ffffffff80ee2bb0(param_3);
      return uVar1;
    }
    if (param_2 == 0xc0168f01) {
      uVar1 = FUN_ffffffff80ee28b0(param_3);
      return uVar1;
    }
  }
  return 0x19;
}

