// btext @ ffffffff8045a6c0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: This function may have set the stack pointer */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void btext(void)

{
  long lVar1;
  undefined4 unaff_retaddr;
  undefined4 in_stack_00000008;
  
  _DAT_00000472 = 0x1234;
  uRamffffffff82f80ff8 = 0xffffffff8045a6e5;
  lVar1 = func_0xffffffff80c1b540(unaff_retaddr,in_stack_00000008);
  *(undefined8 *)(lVar1 + -8) = 0xffffffff8045a6ed;
  func_0xffffffff8073f170();
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}

