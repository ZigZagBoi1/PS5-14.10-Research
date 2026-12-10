// hv_startup_mp @ ffffffff80e42f80  (PS5 kernel 14.22, Ghidra decompilation)


undefined1  [16] hv_startup_mp(uint param_1)

{
  undefined1 auVar1 [16];
  
  auVar1._12_4_ = 0;
  auVar1._8_4_ = param_1;
  vmmcall();
  auVar1._0_8_ = 0xf;
  return auVar1;
}

