// hook_23e4c0 @ ffffffff8023e4c0  (PS5 kernel 14.22, Ghidra decompilation)


void hook_23e4c0(void)

{
  code *pcVar1;
  
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

