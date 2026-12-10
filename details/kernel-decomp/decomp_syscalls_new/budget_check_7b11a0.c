// budget_check_7b11a0 @ ffffffff807b11a0  (PS5 kernel 14.22, Ghidra decompilation)


int budget_check_7b11a0(void)

{
  undefined4 uVar1;
  code *pcVar2;
  long lVar3;
  int iVar4;
  undefined8 local_38;
  long local_30;
  
  local_30 = __stack_chk_guard;
  lVar3 = pfind();
  iVar4 = -1;
  if (lVar3 != 0) {
    uVar1 = *(undefined4 *)(lVar3 + 0x5cc);
    mtx_unlock_flags(lVar3 + 0x148,0,0,0);
    lVar3 = id_rlock(DAT_ffffffff838c4bd8,uVar1,0x2000,&local_38);
    if (lVar3 != 0) {
      iVar4 = 0;
      if (*(int *)(lVar3 + 0x30) != 4) {
        iVar4 = *(int *)(lVar3 + 0x30);
      }
      id_unlock(local_38);
    }
  }
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar4;
}

