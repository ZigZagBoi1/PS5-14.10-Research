// chk_7adee0 @ ffffffff807adee0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 chk_7adee0(void)

{
  code *pcVar1;
  undefined8 uVar2;
  ulong local_28 [3];
  
  local_28[2] = __stack_chk_guard;
  local_28[1] = 0;
  local_28[0] = 0;
  if (((byte)DAT_ffffffff81c94064 & 4) != 0) {
    memcpy(local_28,&DAT_ffffffff81c94088,0x10);
    uVar2 = 1;
    if ((local_28[0] & 0x200) != 0) goto LAB_ffffffff807adf32;
  }
  uVar2 = 0;
LAB_ffffffff807adf32:
  if (__stack_chk_guard != local_28[2]) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

