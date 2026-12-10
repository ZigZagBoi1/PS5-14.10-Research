// sys_getsid @ ffffffff804b0c10  (PS5 kernel 14.22, Ghidra decompilation)


int sys_getsid(long param_1,int *param_2)

{
  int iVar1;
  long lVar2;
  
  if (*param_2 == 0) {
    lVar2 = *(long *)(param_1 + 8);
    mtx_lock_flags(lVar2 + 0x148,0,0,0);
  }
  else {
    lVar2 = pfind();
    if (lVar2 == 0) {
      return 3;
    }
    iVar1 = p_cansee(*(undefined8 *)(param_1 + 0x140),*(undefined8 *)(lVar2 + 0x40));
    if (iVar1 != 0) goto LAB_ffffffff804b0c78;
  }
  iVar1 = 0;
  *(long *)(param_1 + 0x408) = (long)*(int *)(*(long *)(*(long *)(lVar2 + 0xb38) + 0x18) + 0x28);
LAB_ffffffff804b0c78:
  mtx_unlock_flags(lVar2 + 0x148,0,0,0);
  return iVar1;
}

