// opmc_hw_d130 @ ffffffff8080d130  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/orbis_pmc.c (inferred from neighbours) */

void opmc_hw_d130(void)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  uint uVar5;
  
  critical_enter();
  uVar1 = rdmsr(0xc0010240);
  uVar2 = rdmsr(0xc0010242);
  uVar3 = rdmsr(0xc0010244);
  uVar4 = rdmsr(0xc0010246);
  wrmsr(0xc0010240,uVar1 | 0x400000);
  wrmsr(0xc0010242,uVar2 | 0x400000);
  wrmsr(0xc0010244,uVar3 | 0x400000);
  wrmsr(0xc0010246,uVar4 | 0x400000);
  uVar5 = FUN_ffffffff808e6c20
                    ((uint)uVar1 | 0x400000,uVar1 >> 0x20,uVar4 >> 0x20,0xc0010246,uVar2 >> 0x20,
                     (uint)uVar2 | 0x400000);
  if (0x840fbf < uVar5) {
    uVar5 = FUN_ffffffff808e6c20();
    if (uVar5 < 0x840fe0) {
      uVar1 = rdmsr(0xc0010190);
      uVar2 = rdmsr(0xc0010192);
      uVar3 = rdmsr(0xc0010194);
      uVar4 = rdmsr(0xc0010196);
      wrmsr(0xc0010190,uVar1 | 0x400000);
      wrmsr(0xc0010192,uVar2 | 0x400000);
      wrmsr(0xc0010194,uVar3 | 0x400000);
      wrmsr(0xc0010196,uVar4 | 0x400000);
    }
  }
  critical_exit();
  return;
}

