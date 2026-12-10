// ioctl__acm @ ffffffff807e56a0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__acm(undefined8 param_1,long param_2,undefined4 *param_3)

{
  code *pcVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  long local_30;
  long local_28;
  
  local_28 = __stack_chk_guard;
  uVar3 = 0x16;
  if (((!(((uint)param_2 & 0x1fff0000) != 0x300000 || param_3 == (undefined4 *)0x0)) &&
      (uVar3 = FUN_ffffffff806a4c60(&local_30), (int)uVar3 == 0)) && (uVar3 = 0x16, local_30 != 0))
  {
    uVar2 = 0;
    switch(param_2) {
    case 0xc030ab00:
      uVar2 = FUN_ffffffff80b946b0
                        (local_30,param_3[2],*(undefined8 *)(param_3 + 4),
                         *(undefined8 *)(param_3 + 6),param_3 + 8);
      break;
    case 0xc030ab01:
      uVar2 = sceAcmBatch_Wait(local_30,param_3[2],param_3[3],0);
      break;
    case 0xc030ab02:
      uVar2 = FUN_ffffffff80a1b490
                        (*(undefined1 *)(local_30 + 8),*(undefined8 *)(param_3 + 2),
                         *(undefined8 *)(param_3 + 4),*(undefined8 *)(param_3 + 6),
                         *(undefined8 *)(param_3 + 8),*(undefined1 *)(param_3 + 10));
      break;
    case 0xc030ab03:
      FUN_ffffffff80b67ea0(*(undefined4 *)(local_30 + 8));
      uVar2 = 0;
      break;
    default:
      uVar3 = 0x2d;
      if (param_2 != 0xc030ab63) goto LAB_ffffffff807e5797;
    }
    uVar3 = 0;
    *param_3 = uVar2;
  }
LAB_ffffffff807e5797:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

