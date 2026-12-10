// conn_wait_f760 @ ffffffff8059f760  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
conn_wait_f760(long param_1,undefined4 param_2,int param_3,undefined8 param_4,undefined4 param_5,
              int param_6,long *param_7,undefined8 *param_8,undefined8 *param_9,int *param_10,
              byte *param_11)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  undefined8 uVar5;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if ((*(uint *)(param_9 + 4) & 1) != 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00f10(0xffffffff8059fa3d);
    FUN_ffffffff80ec8050(0x18,"blockTimeInfo.flags & BLOCK_TIME_INFO_FLAG_LINKED");
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  *(undefined4 *)((long)param_9 + 0x24) = 5;
  *(undefined4 *)((long)param_9 + 0x2c) = param_5;
  *(uint *)(param_9 + 4) = *(uint *)(param_9 + 4) | 1;
  *param_9 = 0;
  param_9[1] = *(undefined8 *)(*(long *)(param_1 + 0x28) + 0x440);
  **(undefined8 **)(*(long *)(param_1 + 0x28) + 0x440) = param_9;
  *(undefined8 **)(*(long *)(param_1 + 0x28) + 0x440) = param_9;
  sx_xunlock(*(undefined8 *)(param_1 + 0x28),0,0);
  if (*param_7 != 0) {
    sx_xunlock(*param_7 + 0x28,0,0);
    FUN_ffffffff80d923c0(*param_7,*param_8);
    *param_7 = 0;
    *param_8 = 0;
  }
  iVar2 = ipmi_release_kid(param_2,0x8004,1);
  if (iVar2 == 1) {
    sx_xunlock(DAT_ffffffff8277e218,0,0);
    FUN_ffffffff80c7de80(param_1);
    ipmi_free_kid(param_1);
    *param_10 = 2;
    param_11[0x10] = 0;
    param_11[0x11] = 0;
    param_11[0x12] = 0;
    param_11[0x13] = 0;
    param_11[0x14] = 0;
    param_11[0x15] = 0;
    param_11[0x16] = 0;
    param_11[0x17] = 0;
    *param_11 = *param_11 | 8;
    param_11[8] = 0;
    param_11[9] = 0;
    param_11[10] = 0;
    param_11[0xb] = 0;
    param_11[0xc] = 0;
    param_11[0xd] = 0;
    param_11[0xe] = 0;
    param_11[0xf] = 0;
    uVar5 = 0xffffffff;
  }
  else {
    iVar2 = FUN_ffffffff8076acb0(4);
    iVar3 = FUN_ffffffff80e322f0
                      (param_4,DAT_ffffffff8277e218,0x3000,"IpmWSv0",param_6 * DAT_ffffffff83b603d0,
                       0,0x100);
    if (iVar2 != -1) {
      FUN_ffffffff8076ada0(iVar2);
    }
    iVar2 = 4;
    if (iVar3 != -1) {
      iVar2 = iVar3;
    }
    iVar3 = ipmi_acquire_kid(param_2,0x8004,&local_40,0x3ffffff);
    if (iVar3 == 0) {
      if (*(int *)(local_40 + 0x20) == param_3) {
        sx_xlock(DAT_ffffffff8277e218,0,0,0);
        sx_xlock(*(undefined8 *)(param_1 + 0x28),0,0,0);
        uVar4 = *(uint *)(*(long *)(param_1 + 0x28) + 0x20);
        if ((uVar4 & 0x20000000) == 0) {
          if ((*(byte *)(param_9 + 4) & 1) != 0) {
            FUN_ffffffff80e2d1d0(param_1,param_9);
            FUN_ffffffff8074b3f0(*(long *)(param_1 + 0x28) + 0x438,param_9);
            uVar4 = *(uint *)(*(long *)(param_1 + 0x28) + 0x20);
          }
          if ((uVar4 & 0x2000000) != 0) {
            uVar5 = 0;
            *param_10 = iVar2;
            goto LAB_ffffffff8059fa1e;
          }
          iVar2 = 0x25;
          if ((uVar4 & 0x11000000) == 0) {
            iVar2 = 0x10;
          }
          *param_10 = iVar2;
          uVar4 = *(uint *)(*(long *)(param_1 + 0x28) + 0x20);
          param_11[0x10] = 0;
          param_11[0x11] = 0;
          param_11[0x12] = 0;
          param_11[0x13] = 0;
          param_11[0x14] = 0;
          param_11[0x15] = 0;
          param_11[0x16] = 0;
          param_11[0x17] = 0;
          *param_11 = *param_11 | 0xc;
        }
        else {
          *param_10 = 2;
          uVar4 = *(uint *)(*(long *)(param_1 + 0x28) + 0x20);
          param_11[0x10] = 0;
          param_11[0x11] = 0;
          param_11[0x12] = 0;
          param_11[0x13] = 0;
          param_11[0x14] = 0;
          param_11[0x15] = 0;
          param_11[0x16] = 0;
          param_11[0x17] = 0;
          *param_11 = *param_11 | 0xb;
        }
        *(ulong *)(param_11 + 8) = (ulong)uVar4;
        uVar5 = 0xfffffffc;
      }
      else {
        *param_10 = 2;
        param_11[0x10] = 0;
        param_11[0x11] = 0;
        param_11[0x12] = 0;
        param_11[0x13] = 0;
        param_11[0x14] = 0;
        param_11[0x15] = 0;
        param_11[0x16] = 0;
        param_11[0x17] = 0;
        *param_11 = *param_11 | 10;
        param_11[8] = 0;
        param_11[9] = 0;
        param_11[10] = 0;
        param_11[0xb] = 0;
        param_11[0xc] = 0;
        param_11[0xd] = 0;
        param_11[0xe] = 0;
        param_11[0xf] = 0;
        uVar5 = 0xfffffffe;
      }
    }
    else {
      *param_10 = iVar3;
      param_11[0x10] = 0;
      param_11[0x11] = 0;
      param_11[0x12] = 0;
      param_11[0x13] = 0;
      param_11[0x14] = 0;
      param_11[0x15] = 0;
      param_11[0x16] = 0;
      param_11[0x17] = 0;
      *param_11 = *param_11 | 9;
      param_11[8] = 0;
      param_11[9] = 0;
      param_11[10] = 0;
      param_11[0xb] = 0;
      param_11[0xc] = 0;
      param_11[0xd] = 0;
      param_11[0xe] = 0;
      param_11[0xf] = 0;
      uVar5 = 0xffffffff;
    }
  }
LAB_ffffffff8059fa1e:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar5;
}

