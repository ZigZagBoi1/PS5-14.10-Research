// ioctl__sdma @ ffffffff80d0cb10  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4 ioctl__sdma(long param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  undefined4 uVar3;
  long lVar4;
  uint uVar5;
  undefined4 *local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  iVar2 = FUN_ffffffff806a4c60(&local_40);
  uVar3 = 9;
  if ((iVar2 != 0) || (uVar3 = 1, *(long *)(local_40 + 2) != *(long *)(param_5 + 8)))
  goto LAB_ffffffff80d0cc4a;
  if (param_2 == 0xc008470b) {
    mtx_lock_flags(&DAT_ffffffff83f37c58,0,0,0);
    if (*(long *)(local_40 + 4) == 0) {
LAB_ffffffff80d0cc2f:
      uVar3 = 2;
    }
    else {
      uVar3 = FUN_ffffffff8069cbc0(*(long *)(local_40 + 4),param_3,0);
    }
  }
  else if (param_2 == 0xc028470a) {
    mtx_lock_flags(&DAT_ffffffff83f37c58,0,0,0);
    if (*(long *)(local_40 + 4) == 0) goto LAB_ffffffff80d0cc2f;
    uVar3 = _sdma_queue_set_user_rb(*(long *)(local_40 + 4),param_3,*local_40);
  }
  else {
    uVar3 = 0x16;
    if (((param_2 != 0xc0104714) || (1 < *param_3)) || (uVar5 = param_3[1], 9 < uVar5))
    goto LAB_ffffffff80d0cc4a;
    if (param_1 == DAT_ffffffff83f37fa8) {
      uVar3 = 1;
      if (*param_3 == 0 || uVar5 != 4) goto LAB_ffffffff80d0cc4a;
    }
    else {
      uVar3 = 1;
      if (param_1 == DAT_ffffffff83f37fa0 && uVar5 < 2) goto LAB_ffffffff80d0cc4a;
    }
    mtx_lock_flags(&DAT_ffffffff83f37c58,0,0,0);
    lVar4 = *(long *)(local_40 + 4);
    if (lVar4 == 0) {
      uVar5 = param_3[1];
    }
    else {
      uVar5 = param_3[1];
      if ((*param_3 == *(uint *)(lVar4 + 0x20)) && (uVar3 = 0x23, uVar5 == *(uint *)(lVar4 + 0x24)))
      goto LAB_ffffffff80d0cc34;
    }
    lVar4 = _sdma_declare_queue(*param_3,uVar5,0,local_40,0,0,0);
    if (lVar4 == 0) {
      uVar3 = 0x23;
    }
    else {
      if (*(long *)(local_40 + 4) != 0) {
        FUN_ffffffff8069cb80();
      }
      *(long *)(local_40 + 4) = lVar4;
      uVar3 = 0;
      *(uint *)(*(long *)(local_40 + 4) + 0xac) =
           *(uint *)(*(long *)(local_40 + 4) + 0xac) & 0xfffffc3f | (param_3[3] & 1) << 6;
      param_3[2] = 0;
    }
  }
LAB_ffffffff80d0cc34:
  mtx_unlock_flags(&DAT_ffffffff83f37c58,0,0,0);
LAB_ffffffff80d0cc4a:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

