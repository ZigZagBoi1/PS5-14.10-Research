// mode_cf4b80 @ ffffffff80cf4b80  (PS5 kernel 14.22, Ghidra decompilation)


uint mode_cf4b80(void)

{
  int iVar1;
  uint uVar2;
  
  iVar1 = FUN_ffffffff807eb640();
  uVar2 = 0;
  if (iVar1 == 0) {
    iVar1 = FUN_ffffffff807eb560();
    if ((iVar1 == 0) && (iVar1 = FUN_ffffffff807eb960(), iVar1 == 0)) {
      return 0;
    }
    uVar2 = ~DAT_ffffffff83f017f0 & 1;
  }
  return uVar2;
}

