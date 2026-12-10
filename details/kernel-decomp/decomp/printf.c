// printf @ ffffffff80465040  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void printf(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
           undefined8 param_5,undefined8 param_6,undefined1 param_7)

{
  code *pcVar1;
  undefined1 auStack_68 [8];
  undefined8 uStack_60;
  undefined8 uStack_58;
  undefined8 uStack_50;
  undefined8 uStack_48;
  undefined8 uStack_40;
  undefined8 uStack_38;
  undefined1 *puStack_30;
  undefined1 *puStack_28;
  long lStack_18;
  
  puStack_28 = auStack_68;
  puStack_30 = &param_7;
  lStack_18 = ___stack_chk_guard;
  uStack_38 = 0x3000000008;
  uStack_60 = param_2;
  uStack_58 = param_3;
  uStack_50 = param_4;
  uStack_48 = param_5;
  uStack_40 = param_6;
  func_0xffffffff806b6a60(0xffffffff,5,param_1,&uStack_38);
  if (_DAT_ffffffff83c75190 == 0) {
    _DAT_ffffffff83776638 = 1;
  }
  if (___stack_chk_guard != lStack_18) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}

