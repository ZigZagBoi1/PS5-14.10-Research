// ioctl__dce @ ffffffff808a1cf0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__dce(undefined8 param_1,long param_2,undefined8 *param_3,undefined4 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar3 = FUN_ffffffff806a4c60(&local_40);
  if ((int)uVar3 != 0) goto LAB_ffffffff808a1d29;
  uVar3 = 0x16;
  if (param_2 < 0x9ce88211) {
    if (param_2 < 0x80208218) {
      if (param_2 == 0x40d08214) {
        iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        uVar3 = 0x16;
        if (iVar2 != 0) {
          uVar3 = FUN_ffffffff80a74d30(param_3);
        }
      }
      else if (param_2 == 0x80088209) {
        FUN_ffffffff80e755c0(*(undefined8 *)(param_5 + 8),*param_3);
        uVar3 = 0;
      }
      goto LAB_ffffffff808a1d29;
    }
    if (param_2 != 0x80208218) {
      if (param_2 == 0x80288208) {
        uVar3 = FUN_ffffffff80e752f0(local_40,param_3);
        goto LAB_ffffffff808a1d29;
      }
      lVar4 = 0x80308217;
      goto LAB_ffffffff808a1df5;
    }
  }
  else if (param_2 < 0xc0188213) {
    if (param_2 == 0x9ce88211) {
      iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      uVar3 = 0x16;
      if (iVar2 != 0) {
        uVar3 = FUN_ffffffff80a76dc0(0,param_3);
      }
      goto LAB_ffffffff808a1d29;
    }
    lVar4 = 0xc008820b;
LAB_ffffffff808a1df5:
    if (param_2 != lVar4) goto LAB_ffffffff808a1d29;
  }
  else {
    if (param_2 == 0xc0188213) {
      iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      uVar3 = 0x16;
      if (iVar2 != 0) {
        uVar3 = FUN_ffffffff80a777c0(param_3);
      }
      goto LAB_ffffffff808a1d29;
    }
    if (param_2 == 0xc0588212) {
      uVar3 = FUN_ffffffff808a0ee0(local_40,param_3);
      goto LAB_ffffffff808a1d29;
    }
    uVar3 = 0x16;
    if (param_2 != 0xc0208219) goto LAB_ffffffff808a1d29;
  }
  uVar3 = FUN_ffffffff80a751e0(*(undefined8 *)(local_40 + 0x18),param_2,param_3,param_4,param_5);
LAB_ffffffff808a1d29:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

