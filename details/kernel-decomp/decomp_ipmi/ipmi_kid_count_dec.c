// ipmi_kid_count_dec @ ffffffff808170f0  (PS5 kernel 14.22, Ghidra decompilation)


void ipmi_kid_count_dec(int param_1,int param_2)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  
  FUN_ffffffff80e78770(&allproc_lock,0,0,0);
  lVar2 = *(long *)(DAT_ffffffff837c9e38 + ((long)param_1 & DAT_ffffffff837c9e30) * 8);
  while( true ) {
    if (lVar2 == 0) {
      FUN_ffffffff80e79700(&allproc_lock,0,0);
      return;
    }
    if (*(int *)(lVar2 + 0xbc) == param_1) break;
    lVar2 = *(long *)(lVar2 + 0xc0);
  }
  lVar1 = lVar2 + 0x148;
  mtx_lock_flags(lVar1,0,0,0);
  mtx_unlock_flags(lVar1,0,0,0);
  FUN_ffffffff80e79700(&allproc_lock,0,0);
  mtx_lock_flags(lVar1,0,0,0);
  if (param_2 == 0x8001) {
    iVar4 = *(int *)(lVar2 + 0x540);
    *(int *)(lVar2 + 0x540) = iVar4 + -1;
  }
  else if (param_2 == 0x8002) {
    iVar4 = *(int *)(lVar2 + 0x548);
    *(int *)(lVar2 + 0x548) = iVar4 + -1;
  }
  else {
    if (param_2 != 0x8004) {
      mtx_unlock_flags(lVar1,0,0,0);
      return;
    }
    iVar4 = *(int *)(lVar2 + 0x544);
    *(int *)(lVar2 + 0x544) = iVar4 + -1;
  }
  mtx_unlock_flags(lVar1,0,0,0);
  if (iVar4 == 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a017c0(0xffffffff80817225,param_2,(long)*(int *)(lVar2 + 0xbc),lVar2 + 0x5e4);
    FUN_ffffffff80ec8050
              (8,"number of kid unferflow, type=0x%08x [p:0x%08x:%s]",param_2,
               *(undefined4 *)(lVar2 + 0xbc),lVar2 + 0x5e4);
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return;
}

