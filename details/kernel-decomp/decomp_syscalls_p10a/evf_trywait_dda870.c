// evf_trywait_dda870 @ ffffffff80dda870  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 evf_trywait_dda870(ulong *param_1,ulong param_2,uint param_3,ulong *param_4)

{
  ulong uVar1;
  undefined8 uVar2;
  
  mtx_lock_flags(param_1 + 4,0,0,0);
  uVar2 = 0xd;
  if (((param_1[9] & 0x1000) != 0) ||
     (((param_1[9] & 0x10) != 0 && (uVar2 = 1, *(int *)((long)param_1 + 0x4c) != 0))))
  goto LAB_ffffffff80dda913;
  uVar1 = *param_1;
  if ((param_3 & 1) == 0) {
    if ((uVar1 & param_2) == 0) {
LAB_ffffffff80dda8fa:
      uVar2 = 0x10;
      if (param_4 != (ulong *)0x0) {
        *param_4 = uVar1;
      }
      goto LAB_ffffffff80dda913;
    }
  }
  else if ((uVar1 & param_2) != param_2) goto LAB_ffffffff80dda8fa;
  if (param_4 != (ulong *)0x0) {
    *param_4 = uVar1;
  }
  uVar2 = 0;
  if ((param_3 & 0x10) == 0) {
    if ((param_3 & 0x20) == 0) goto LAB_ffffffff80dda913;
    uVar1 = ~param_2 & *param_1;
  }
  else {
    uVar1 = 0;
  }
  *param_1 = uVar1;
LAB_ffffffff80dda913:
  mtx_unlock_flags(param_1 + 4,0,0,0);
  return uVar2;
}

