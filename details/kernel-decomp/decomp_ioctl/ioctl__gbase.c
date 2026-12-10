// ioctl__gbase @ ffffffff80a40610  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__gbase(undefined8 param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  ulong *in_GS_OFFSET;
  undefined1 local_30 [8];
  long local_28;
  
  local_28 = __stack_chk_guard;
  iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar2 == 0) {
    uVar5 = 1;
    goto LAB_ffffffff80a407d4;
  }
  uVar5 = FUN_ffffffff806a4c60(local_30);
  if ((int)uVar5 != 0) goto LAB_ffffffff80a407d4;
  sx_xlock(&DAT_ffffffff83cb8d18,0,0,0);
  if (param_2 < 0x8004b201) {
    if (param_2 == 0x4004b200) {
      uVar4 = FUN_ffffffff80bf3570(0x203a);
      switch(uVar4 & 3) {
      case 0:
        *param_3 = 0;
        break;
      case 1:
        *param_3 = 1;
        break;
      case 2:
        *param_3 = 2;
        break;
      case 3:
        iVar2 = FUN_ffffffff80682ba0();
        if (iVar2 == 0) {
          *param_3 = 4;
        }
        else {
          *param_3 = 3;
        }
      }
    }
    else if (param_2 == 0x4004b202) {
      iVar2 = FUN_ffffffff80682ba0();
      *param_3 = (uint)(DAT_ffffffff83cb8d08 != 0 && iVar2 != 0);
    }
    else {
LAB_ffffffff80a4074b:
      printf("%s : IOCTL : unknown cmd=%ldd. do nothing on ARIEL\n","gbase_ioctl",param_2);
    }
LAB_ffffffff80a4079e:
    uVar4 = 0;
  }
  else if (param_2 == 0x8004b201) {
    uVar4 = gc_reset();
  }
  else {
    if (param_2 != 0xc0044512) {
      if (param_2 != 0xc0044513) goto LAB_ffffffff80a4074b;
      iVar2 = FUN_ffffffff80682ba0();
      iVar3 = maybe_nvme_ctrlr_cmd_identify_controller(0x8c);
      uVar4 = DAT_ffffffff827815e0;
      if (iVar2 == 0) {
        if ((iVar3 != 0) && (0 < (int)DAT_ffffffff827815e0)) {
          uVar4 = 1;
        }
      }
      else if (iVar3 != 0) {
        if (1 < (int)DAT_ffffffff827815e0) {
          uVar4 = 2;
        }
        *param_3 = uVar4;
        goto LAB_ffffffff80a4079e;
      }
      *param_3 = uVar4;
      goto LAB_ffffffff80a4079e;
    }
    uVar4 = FUN_ffffffff80a40810(*param_3);
  }
  uVar5 = (ulong)uVar4;
  if ((DAT_ffffffff83cb8d30 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    sx_xunlock();
  }
  else {
    sx_sunlock(&DAT_ffffffff83cb8d18,0,0);
  }
LAB_ffffffff80a407d4:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar5;
}

