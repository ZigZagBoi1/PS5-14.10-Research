// mode_cf4bc0 @ ffffffff80cf4bc0  (PS5 kernel 14.22, Ghidra decompilation)


bool mode_cf4bc0(void)

{
  int iVar1;
  
  iVar1 = FUN_ffffffff807eb640();
  if (iVar1 == 0) {
    iVar1 = FUN_ffffffff807eb560();
    if (iVar1 == 0) {
      iVar1 = FUN_ffffffff807eb960();
      if (iVar1 == 0) {
        return false;
      }
    }
  }
  return ((byte)DAT_ffffffff83f017f0 & 4) == 0;
}

