// ioctl__icc_device_power @ ffffffff8052af70  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__icc_device_power(undefined8 param_1,undefined8 param_2,undefined1 *param_3)

{
  undefined8 uVar1;
  
  switch(param_2) {
  case 0x40019c02:
    uVar1 = 3;
    break;
  case 0x40019c03:
  case 0x40019c05:
  case 0x40019c07:
    return 0x4e;
  case 0x40019c04:
    uVar1 = FUN_ffffffff80600770(param_3);
    return uVar1;
  case 0x40019c06:
    uVar1 = 0;
    break;
  case 0x40019c08:
    uVar1 = 1;
    break;
  default:
    switch(param_2) {
    case 0x80019c01:
      uVar1 = FUN_ffffffff8052a720(3,*param_3);
      return uVar1;
    default:
      return 0x4e;
    case 0x80019c03:
      uVar1 = FUN_ffffffff80600790(*param_3);
      return uVar1;
    case 0x80019c05:
      uVar1 = FUN_ffffffff8052a720(0,*param_3);
      return uVar1;
    case 0x80019c07:
      uVar1 = icc_device_power_control(*param_3);
      return uVar1;
    }
  }
  uVar1 = FUN_ffffffff8052ab20(uVar1,param_3);
  return uVar1;
}

