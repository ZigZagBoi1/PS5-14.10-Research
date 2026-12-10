// syscall_thread_enter @ ffffffff80b0c860  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 syscall_thread_enter(undefined8 param_1,long param_2)

{
  code *pcVar1;
  undefined8 uVar2;
  
  uVar2 = 0;
  if (((*(uint *)(param_2 + 0x2c) & 1) == 0) && (uVar2 = 0x4e, (*(uint *)(param_2 + 0x2c) & 6) == 0)
     ) {
    maybe___rw_wunlock_hard();
    FUN_ffffffff80a00f10(0xffffffff80b0c875);
    maybe_panic(3,"Dynamic syscall is no longer supported.");
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

