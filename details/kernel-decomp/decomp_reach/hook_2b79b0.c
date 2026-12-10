// hook_2b79b0 @ ffffffff802b79b0  (PS5 kernel 14.22, Ghidra decompilation)


void hook_2b79b0(void)

{
  code *pcVar1;
  
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

