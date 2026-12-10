// chan_write_impl @ ffffffff805a7d30  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 chan_write_impl(long param_1,ulong param_2,long param_3,ulong param_4,int param_5)

{
  long lVar1;
  code *pcVar2;
  uint uVar3;
  undefined8 uVar4;
  ulong uVar5;
  ulong uVar6;
  undefined8 *puVar7;
  undefined8 *in_GS_OFFSET;
  
  uVar5 = param_2 & 0xffffffff;
  uVar4 = 0xc;
  if (param_4 + uVar5 <= *(ulong *)(param_1 + 0x10)) {
    puVar7 = *(undefined8 **)(param_1 + 0x20);
    if (0x1f7 < (uint)param_2) {
      uVar5 = param_2 >> 3 & 0x1fffffff;
      uVar6 = uVar5 / 0x3f;
      do {
        puVar7 = (undefined8 *)*puVar7;
        uVar3 = (int)uVar6 - 1;
        uVar6 = (ulong)uVar3;
      } while (uVar3 != 0);
      uVar5 = (ulong)((uint)param_2 + (int)(uVar5 / 0x3f) * -0x1f8);
    }
    if (param_4 != 0) {
      lVar1 = (long)puVar7 + uVar5 + 8;
      uVar6 = 0x1f8 - uVar5;
      if (param_4 < 0x1f8 - uVar5) {
        uVar6 = param_4;
      }
      if (param_5 == 0) {
        FUN_ffffffff80460ce0(lVar1,param_3,uVar6);
      }
      else {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
        uVar4 = copyin(param_3,lVar1,uVar6);
        if ((int)uVar4 != 0) {
          return uVar4;
        }
      }
      while (uVar5 = uVar6, uVar6 = param_4 - uVar5, uVar6 != 0) {
        puVar7 = (undefined8 *)*puVar7;
        if (0x1f7 < uVar6) {
          uVar6 = 0x1f8;
        }
        if (param_5 == 0) {
          FUN_ffffffff80460ce0(puVar7 + 1,param_3 + uVar5,uVar6);
        }
        else {
          FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
          uVar4 = copyin(param_3 + uVar5,puVar7 + 1,uVar6);
          if ((int)uVar4 != 0) {
            return uVar4;
          }
        }
        uVar6 = uVar6 + uVar5;
        if (param_4 < uVar6) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0(0xffffffff805a7e88,param_4,uVar6,uVar5);
          FUN_ffffffff80ec8050
                    (0x18,"writeChannelData(), size=%zu doneSize=%zu, prevDoneSize=%zu",param_4,
                     uVar6,uVar5);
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

