// chan_read_impl @ ffffffff805a7ed0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 chan_read_impl(long param_1,long param_2,uint param_3,ulong param_4,int param_5)

{
  long lVar1;
  code *pcVar2;
  uint uVar3;
  undefined8 uVar4;
  ulong uVar5;
  undefined8 *puVar6;
  ulong uVar7;
  undefined8 *in_GS_OFFSET;
  
  uVar5 = (ulong)param_3;
  uVar4 = 0xc;
  if (param_4 + uVar5 <= *(ulong *)(param_2 + 0x10)) {
    puVar6 = *(undefined8 **)(param_2 + 0x20);
    if (0x1f7 < param_3) {
      uVar5 = (ulong)(param_3 >> 3) / 0x3f;
      do {
        puVar6 = (undefined8 *)*puVar6;
        uVar3 = (int)uVar5 - 1;
        uVar5 = (ulong)uVar3;
      } while (uVar3 != 0);
      uVar5 = (ulong)(param_3 + ((param_3 >> 3) / 0x3f) * -0x1f8);
    }
    if (param_4 != 0) {
      lVar1 = (long)puVar6 + uVar5 + 8;
      uVar7 = 0x1f8 - uVar5;
      if (param_4 < 0x1f8 - uVar5) {
        uVar7 = param_4;
      }
      if (param_5 == 0) {
        FUN_ffffffff80460ce0(param_1,lVar1,uVar7);
      }
      else {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        uVar4 = copyout(lVar1,param_1,uVar7);
        if ((int)uVar4 != 0) {
          return uVar4;
        }
      }
      while (uVar5 = uVar7, uVar7 = param_4 - uVar5, uVar7 != 0) {
        puVar6 = (undefined8 *)*puVar6;
        if (0x1f7 < uVar7) {
          uVar7 = 0x1f8;
        }
        if (param_5 == 0) {
          FUN_ffffffff80460ce0(param_1 + uVar5,puVar6 + 1,uVar7);
        }
        else {
          FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
          uVar4 = copyout(puVar6 + 1,param_1 + uVar5,uVar7);
          if ((int)uVar4 != 0) {
            return uVar4;
          }
        }
        uVar7 = uVar7 + uVar5;
        if (param_4 < uVar7) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0(0xffffffff805a8028,param_4,uVar7,uVar5);
          FUN_ffffffff80ec8050
                    (0x1c,"readChannelData(), size=%zu doneSize=%zu, prevDoneSize=%zu",param_4,uVar7
                     ,uVar5);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
      }
    }
    uVar4 = 0;
  }
  return uVar4;
}

