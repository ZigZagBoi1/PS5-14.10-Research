// dyn_5558e0 @ ffffffff805558e0  (PS5 kernel 14.22, Ghidra decompilation)


int dyn_5558e0(long param_1)

{
  code *pcVar1;
  long lVar2;
  int iVar3;
  undefined8 *in_GS_OFFSET;
  undefined1 local_b8 [8];
  long local_b0;
  ulong local_98;
  uint local_8c;
  long local_50;
  ulong local_38;
  long local_30;
  
  local_30 = __stack_chk_guard;
  *(undefined4 *)(param_1 + 0xcd0) = 0;
  bzero(local_b8,0x20);
  iVar3 = FUN_ffffffff805554c0(param_1,&local_98);
  lVar2 = local_50;
  if (iVar3 != 0) {
    printf("### <%d> get_proc_param=%x\n",*(undefined4 *)(param_1 + 0xbc),iVar3);
    goto LAB_ffffffff8055594b;
  }
  if (local_50 != 0 && (0x4f < local_98 && 2 < local_8c)) {
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar3 = copyin_460eb0(lVar2,&local_38,8);
    if (iVar3 != 0) {
      printf("### <%d> copyin=0x%x uaddr=0x%p\n",*(undefined4 *)(param_1 + 0xbc),iVar3,local_50);
      goto LAB_ffffffff8055594b;
    }
    if (0x20 < local_38) {
      printf("### <%d> objsz=%lx\n",*(undefined4 *)(param_1 + 0xbc),local_38);
      iVar3 = 0x16;
      goto LAB_ffffffff8055594b;
    }
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar3 = copyin_460eb0(local_50,local_b8,local_38);
    if (iVar3 != 0) goto LAB_ffffffff8055594b;
  }
  if (local_b0 == 0) {
    iVar3 = 0;
  }
  else {
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar3 = copyin_460eb0(local_b0,param_1 + 0xcd0,4);
  }
LAB_ffffffff8055594b:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar3;
}

