// ipmi_d923c0 @ ffffffff80d923c0  (PS5 kernel 14.22, Ghidra decompilation)


void ipmi_d923c0(long param_1,undefined8 param_2)

{
  int *piVar1;
  int iVar2;
  long *in_GS_OFFSET;
  
  LOCK();
  *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
  UNLOCK();
  param_1 = param_1 + 0xa0;
  sx_xlock(param_1,0,0,0);
  FUN_ffffffff80d91fe0(param_1,param_2,0);
  sx_xunlock(param_1,0,0);
  LOCK();
  piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
  iVar2 = *piVar1;
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (iVar2 == -0x7fffffff) {
    FUN_ffffffff808c3e40();
    return;
  }
  return;
}

