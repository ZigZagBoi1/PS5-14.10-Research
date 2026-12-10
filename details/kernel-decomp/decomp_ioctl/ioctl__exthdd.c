// ioctl__exthdd @ ffffffff809a4630  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__exthdd(undefined8 param_1,long param_2,long param_3)

{
  undefined4 uVar1;
  ulong in_RAX;
  
  if (param_2 == 0xc2204502) {
    uVar1 = FUN_ffffffff809a3c40
                      (param_3,*(undefined8 *)(param_3 + 0x200),param_3 + 0x208,0,
                       *(undefined4 *)(param_3 + 0x218),0,in_RAX & 0xffffffff00000000);
  }
  else {
    if (param_2 != 0xc2204501) {
      return 0xfffffffd;
    }
    uVar1 = FUN_ffffffff809a37d0
                      (param_3,*(undefined8 *)(param_3 + 0x200),param_3 + 0x208,0,
                       *(undefined4 *)(param_3 + 0x218),0);
  }
  switch(uVar1) {
  case 0:
    break;
  case 0xffffffcc:
    uVar1 = 0x800f0434;
    break;
  default:
    uVar1 = 0x800f0405;
    break;
  case 0xffffffd2:
    uVar1 = 0x800f042e;
    break;
  case 0xffffffdc:
    uVar1 = 0x800f0435;
    break;
  case 0xffffffea:
    uVar1 = 0x800f0416;
    break;
  case 0xfffffff3:
    uVar1 = 0x800f040d;
  }
  *(undefined4 *)(param_3 + 0x21c) = uVar1;
  return 0;
}

