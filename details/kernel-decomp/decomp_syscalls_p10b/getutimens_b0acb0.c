// getutimens_b0acb0 @ ffffffff80b0acb0  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/vfs_syscalls.c (inferred from neighbours) */

undefined8 getutimens_b0acb0(long param_1,undefined8 *param_2,byte *param_3)

{
  code *pcVar1;
  undefined8 uVar2;
  ulong uVar3;
  undefined8 *in_GS_OFFSET;
  undefined8 local_40;
  undefined8 local_38;
  long local_30;
  
  local_30 = __stack_chk_guard;
  mac_devfs_init(&local_40);
  param_3[0] = 0;
  param_3[1] = 0;
  param_3[2] = 0;
  param_3[3] = 0;
  if (param_1 == 0) {
    param_2[1] = local_38;
    *param_2 = local_40;
    param_2[2] = local_40;
    param_2[3] = local_38;
    *param_3 = *param_3 | 1;
  }
  else {
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    uVar2 = copyin_460eb0(param_1,param_2,0x20);
    if ((int)uVar2 != 0) goto LAB_ffffffff80b0ad70;
    uVar3 = param_2[1];
    if (uVar3 == 0xfffffffffffffffe) {
      if (param_2[3] == -2) {
        *param_3 = *param_3 | 2;
        uVar3 = param_2[1];
        goto LAB_ffffffff80b0ad30;
      }
LAB_ffffffff80b0ad42:
      *param_2 = 0xffffffffffffffff;
    }
    else {
LAB_ffffffff80b0ad30:
      if (uVar3 == 0xffffffffffffffff) {
        if (param_2[3] == -1) {
          *param_3 = *param_3 | 1;
          uVar3 = param_2[1];
          goto joined_r0xffffffff80b0adfb;
        }
      }
      else {
joined_r0xffffffff80b0adfb:
        if (uVar3 != 0xffffffffffffffff) {
          if (uVar3 == 0xfffffffffffffffe) goto LAB_ffffffff80b0ad42;
          uVar2 = 0x16;
          if (999999999 < uVar3) goto LAB_ffffffff80b0ad70;
          goto LAB_ffffffff80b0adb1;
        }
      }
      param_2[1] = local_38;
      *param_2 = local_40;
    }
LAB_ffffffff80b0adb1:
    uVar3 = param_2[3];
    if (uVar3 == 0xffffffffffffffff) {
      param_2[3] = local_38;
      param_2[2] = local_40;
    }
    else if (uVar3 == 0xfffffffffffffffe) {
      param_2[2] = 0xffffffffffffffff;
    }
    else {
      uVar2 = 0x16;
      if (999999999 < uVar3) goto LAB_ffffffff80b0ad70;
    }
  }
  uVar2 = 0;
LAB_ffffffff80b0ad70:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

