// conn_find_server_f430 @ ffffffff8059f430  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 conn_find_server_f430(undefined8 param_1,long *param_2)

{
  long lVar1;
  int iVar2;
  
  lVar1 = *(long *)(DAT_ffffffff8277e218 + 0x20);
  while( true ) {
    if (lVar1 == 0) {
      return 3;
    }
    iVar2 = FUN_ffffffff80ae1a90(param_1,*(undefined8 *)(lVar1 + -0x10),0x20);
    if ((iVar2 == 0) && ((*(byte *)(lVar1 + 0x54) & 2) != 0)) break;
    lVar1 = *(long *)(lVar1 + 0x28);
  }
  *param_2 = lVar1 + -0x28;
  return 0;
}

