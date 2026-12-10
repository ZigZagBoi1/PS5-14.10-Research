// opmc_hw_d390 @ ffffffff8080d390  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/orbis_pmc.c (inferred from neighbours) */

ulong opmc_hw_d390(uint param_1,ulong param_2)

{
  ulong uVar1;
  
  if (param_1 == 0xffffffff) {
    wrmsr(0xc0010241,param_2);
    wrmsr(0xc0010243,param_2);
    wrmsr(0xc0010245,param_2);
    wrmsr(0xc0010247,param_2);
    uVar1 = FUN_ffffffff808e6c20(0xffffffff,(int)param_2,(int)(param_2 >> 0x20),0xc0010247);
    if (0x840fbf < (uint)uVar1) {
      uVar1 = FUN_ffffffff808e6c20();
      if ((uint)uVar1 < 0x840fe0) {
        wrmsr(0xc0010191,param_2);
        wrmsr(0xc0010193,param_2);
        wrmsr(0xc0010195,param_2);
        wrmsr(0xc0010197,param_2);
        uVar1 = param_2;
      }
    }
  }
  else if (param_1 < 4) {
    wrmsr(param_1 * 2 | 0xc0010241,param_2);
    uVar1 = param_2 & 0xffffffff;
  }
  else {
    wrmsr(param_1 * 2 + 0xc0010189,param_2);
    uVar1 = param_2 & 0xffffffff;
  }
  return uVar1;
}

