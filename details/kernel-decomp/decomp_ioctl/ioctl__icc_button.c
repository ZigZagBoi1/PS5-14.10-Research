// ioctl__icc_button @ ffffffff80c04830  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__icc_button(undefined8 param_1,long param_2,uint *param_3)

{
  uint uVar1;
  code *pcVar2;
  undefined8 uVar3;
  undefined1 local_81d;
  byte local_81c;
  ushort local_81b;
  undefined1 local_819;
  undefined1 local_818 [2032];
  long local_28;
  
  local_28 = __stack_chk_guard;
  if (param_2 == 0xc004c802) {
    if (param_3 == (uint *)0x0) {
LAB_ffffffff80c048df:
      uVar3 = 0x16;
      goto LAB_ffffffff80c048e4;
    }
    uVar1 = *param_3;
    local_819 = (undefined1)uVar1;
    uVar3 = FUN_ffffffff80c53d60(local_818,8,0,&local_819,1,&local_81d,4);
    if ((int)uVar3 != 0) goto LAB_ffffffff80c048e4;
    *param_3 = (uint)local_81c << 8 | uVar1 & 0xff | (uint)local_81b << 0x10;
  }
  else {
    uVar3 = 0x19;
    if (param_2 != 0x8001c801) goto LAB_ffffffff80c048e4;
    if (param_3 == (uint *)0x0) goto LAB_ffffffff80c048df;
    DAT_ffffffff83dedfa8 = (undefined1)*param_3;
  }
  uVar3 = 0;
LAB_ffffffff80c048e4:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar3;
}

