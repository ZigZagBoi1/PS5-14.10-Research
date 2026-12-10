// ip6_clearpktopts @ ffffffff808413f0  (PS5 kernel 14.22, Ghidra decompilation)


void ip6_clearpktopts(long param_1,int param_2)

{
  int iVar1;
  
  if (param_1 == 0) {
    return;
  }
  switch(param_2) {
  default:
    goto LAB_ffffffff808415eb;
  case 0x23:
    break;
  case 0x2f:
    *(undefined4 *)(param_1 + 8) = 0xffffffff;
    return;
  case 0x30:
code_r0xffffffff80841465:
    if (*(long *)(param_1 + 0x20) != 0) {
      mtx_lock_flags(*(long *)(param_1 + 0x20) + 0xc0,0,0,0);
      iVar1 = *(int *)(*(long *)(param_1 + 0x20) + 0x7c);
      if (iVar1 < 2) {
        func_0xffffffff805f9750();
      }
      else {
        *(int *)(*(long *)(param_1 + 0x20) + 0x7c) = iVar1 + -1;
        mtx_unlock_flags(*(long *)(param_1 + 0x20) + 0xc0,0,0,0);
      }
      *(undefined8 *)(param_1 + 0x20) = 0;
    }
    if (*(long *)(param_1 + 0x18) != 0) {
      free(*(long *)(param_1 + 0x18),&M_IP6OPT);
    }
    *(undefined8 *)(param_1 + 0x18) = 0;
    if (param_2 != 0x23) {
      if (param_2 != -1) {
        return;
      }
      goto code_r0xffffffff808414fc;
    }
    break;
  case 0x31:
code_r0xffffffff808414fc:
    if (*(long *)(param_1 + 0x60) != 0) {
      free(*(long *)(param_1 + 0x60),&M_IP6OPT);
    }
    *(undefined8 *)(param_1 + 0x60) = 0;
    if ((param_2 != 0x23) && (param_2 != -1)) {
      return;
    }
    break;
  case 0x32:
    goto code_r0xffffffff808415c8;
  case 0x33:
    goto code_r0xffffffff80841550;
  case 0x3d:
    *(undefined4 *)(param_1 + 0xc0) = 0xffffffff;
    return;
  case -1:
  case 0x2e:
    if (*(long *)(param_1 + 0x10) != 0) {
      free(*(long *)(param_1 + 0x10),&M_IP6OPT);
    }
    *(undefined8 *)(param_1 + 0x10) = 0;
    if (param_2 != 0x23) {
      if (param_2 != -1) {
        return;
      }
      *(undefined4 *)(param_1 + 8) = 0xffffffff;
      *(undefined4 *)(param_1 + 0xc0) = 0xffffffff;
      goto code_r0xffffffff80841465;
    }
  }
  if (*(long *)(param_1 + 0x68) != 0) {
    free(*(long *)(param_1 + 0x68),&M_IP6OPT);
  }
  *(undefined8 *)(param_1 + 0x68) = 0;
  if (param_2 == -1) {
code_r0xffffffff80841550:
    if (*(long *)(param_1 + 0x70) != 0) {
      free(*(long *)(param_1 + 0x70),&M_IP6OPT);
    }
    *(undefined8 *)(param_1 + 0x70) = 0;
    if (*(long *)(param_1 + 0x78) != 0) {
      mtx_lock_flags(*(long *)(param_1 + 0x78) + 0xc0,0,0,0);
      iVar1 = *(int *)(*(long *)(param_1 + 0x78) + 0x7c);
      if (iVar1 < 2) {
        func_0xffffffff805f9750();
      }
      else {
        *(int *)(*(long *)(param_1 + 0x78) + 0x7c) = iVar1 + -1;
        mtx_unlock_flags(*(long *)(param_1 + 0x78) + 0xc0,0,0,0);
      }
      *(undefined8 *)(param_1 + 0x78) = 0;
    }
    if ((param_2 == 0x32) || (param_2 == -1)) {
code_r0xffffffff808415c8:
      if (*(long *)(param_1 + 0xb8) != 0) {
        free(*(long *)(param_1 + 0xb8),&M_IP6OPT);
      }
      *(undefined8 *)(param_1 + 0xb8) = 0;
    }
  }
LAB_ffffffff808415eb:
  return;
}

