// ipmi_client_cleanup_c7de80 @ ffffffff80c7de80  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmi_client_cleanup_c7de80(long param_1)

{
  uint uVar1;
  long lVar2;
  
  lVar2 = *(long *)(param_1 + 0x28);
  *(undefined8 *)(param_1 + 0x28) = 0;
  sx_xlock(lVar2,0,0,0);
  uVar1 = *(uint *)(lVar2 + 0x20);
  *(uint *)(lVar2 + 0x20) = uVar1 & 0xfffffffe;
  sx_xunlock(lVar2,0,0);
  if ((uVar1 & 2) == 0) {
    thunk_FUN_ffffffff80e78750(lVar2);
    uma_zfree(DAT_ffffffff8277e220,lVar2,0);
  }
  return 0;
}

