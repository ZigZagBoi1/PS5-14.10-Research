// sys_getppid @ ffffffff804b0a50  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 sys_getppid(long param_1)

{
  long lVar1;
  long lVar2;
  int iVar3;
  
  lVar1 = *(long *)(param_1 + 8);
  lVar2 = lVar1 + 0x148;
  mtx_lock_flags(lVar2,0,0,0);
  if ((*(byte *)(lVar1 + 0xb1) & 8) == 0) {
    iVar3 = *(int *)(*(long *)(lVar1 + 0xe0) + 0xbc);
    mtx_unlock_flags(lVar2,0,0,0);
  }
  else {
    mtx_unlock_flags(lVar2,0,0,0);
    func_0xffffffff80e78770(&proctree_lock,0,0,0);
    lVar2 = func_0xffffffff80e12a90(lVar1);
    iVar3 = *(int *)(lVar2 + 0xbc);
    func_0xffffffff80e79700(&proctree_lock,0,0);
  }
  *(long *)(param_1 + 0x408) = (long)iVar3;
  return 0;
}

