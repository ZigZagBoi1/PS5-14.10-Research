// sys_mmap @ ffffffff80cdfef0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sys_mmap(undefined8 param_1,undefined8 *param_2)

{
  code *pcVar1;
  undefined8 uStack_50;
  undefined8 uStack_48;
  undefined4 uStack_40;
  undefined4 uStack_38;
  undefined8 uStack_30;
  undefined4 uStack_28;
  undefined8 uStack_20;
  long lStack_18;
  
  lStack_18 = ___stack_chk_guard;
  uStack_50 = *param_2;
  uStack_48 = param_2[1];
  uStack_40 = *(undefined4 *)(param_2 + 2);
  uStack_38 = *(undefined4 *)(param_2 + 3);
  uStack_30 = 0;
  uStack_28 = *(undefined4 *)(param_2 + 4);
  uStack_20 = param_2[5];
  func_0xffffffff80cdff60(param_1,&uStack_50);
  if (___stack_chk_guard != lStack_18) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return;
}

