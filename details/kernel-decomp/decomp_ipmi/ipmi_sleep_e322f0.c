// ipmi_sleep_e322f0 @ ffffffff80e322f0  (PS5 kernel 14.22, Ghidra decompilation)


undefined4
ipmi_sleep_e322f0(undefined4 *param_1,undefined *param_2,uint param_3,undefined8 param_4,
                 long param_5,undefined8 param_6,undefined4 param_7)

{
  ulong uVar1;
  code *pcVar2;
  int iVar3;
  undefined4 uVar4;
  int iVar5;
  ulong uVar6;
  int iVar7;
  ulong *in_GS_OFFSET;
  undefined *local_40;
  undefined8 local_38;
  
  uVar1 = *in_GS_OFFSET;
  iVar3 = FUN_ffffffff80d2f990();
  if (((iVar3 != 0) && ((*(byte *)(*(long *)(uVar1 + 8) + 0x338) & 0x40) != 0)) &&
     ((*(byte *)(uVar1 + 0xec) & 4) == 0)) {
    FUN_ffffffff8023f210(1,0,param_4);
  }
  if (param_2 == (undefined *)0x0) {
    local_40 = (undefined *)0x0;
  }
  else {
    local_40 = (&PTR_PTR_ffffffff827a8b30)[(byte)param_2[0xb] & 0xf];
  }
  if (*(short *)(uVar1 + 0x114) == 0) {
    iVar3 = 0;
    if ((param_3 & 0x5000) == 0x1000) {
      iVar3 = FUN_ffffffff8076acb0(4);
    }
    if (*(long *)(uVar1 + 0xf8) != 0) {
      FUN_ffffffff80e47bb0(uVar1);
    }
    FUN_ffffffff80e46a70(param_1);
    iVar7 = 0;
    uVar6 = DAT_ffffffff83778910 & 0xfffffffffffffff8;
    if (uVar6 == uVar1) {
      iVar7 = 0;
      do {
        if (*(short *)(uVar1 + 0x114) != 0) break;
        mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
        iVar7 = iVar7 + 1;
      } while ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar6);
    }
    local_38 = 0xffffffffffffffff;
    if ((param_2 != &DAT_ffffffff837788f8 && param_2 != (undefined *)0x0) &&
       ((local_40[8] & 4) == 0)) {
      pcVar2 = *(code **)(local_40 + 0x30);
      if (0x11 < ((ulong)((long)&LAB_ffffffff80474b28 + -(long)pcVar2) >> 3 | -(long)pcVar2 << 0x3d)
         ) {
        FUN_ffffffff80658740(&DAT_ffffffff82e3c000,pcVar2);
      }
      local_38 = (*pcVar2)(param_2);
    }
    FUN_ffffffff80e46b20
              (param_1,param_2,param_4,
               ((param_3 & 0x1000) >> 4) +
               (uint)(param_1 < &DAT_ffffffff8400b410 && (undefined4 *)0xffffffff8400b3cf < param_1)
               * 2,0);
    if (param_5 != 0) {
      FUN_ffffffff80e46d90(param_1,param_5,param_6,param_7);
    }
    if ((param_2 != (undefined *)0x0) && ((local_40[8] & 4) != 0)) {
      FUN_ffffffff80e46af0(param_1);
      pcVar2 = *(code **)(local_40 + 0x30);
      if (0x11 < ((ulong)((long)&LAB_ffffffff80474b28 + -(long)pcVar2) >> 3 | -(long)pcVar2 << 0x3d)
         ) {
        FUN_ffffffff80658740(&DAT_ffffffff82e3c020,pcVar2);
      }
      local_38 = (*pcVar2)(param_2);
      FUN_ffffffff80e46a70(param_1);
    }
    if ((param_3 & 0x1000) == 0 || param_5 == 0) {
      if (param_5 == 0) {
        if ((param_3 & 0x1000) == 0) {
          FUN_ffffffff80e46f70(param_1,param_3 & 0xfff);
          uVar4 = 0;
        }
        else {
          uVar4 = FUN_ffffffff80e47100(param_1);
        }
      }
      else {
        uVar4 = FUN_ffffffff80e473e0(param_1);
      }
    }
    else {
      uVar4 = FUN_ffffffff80e474c0(param_1);
    }
    iVar5 = FUN_ffffffff80d2f990();
    if (((iVar5 != 0) && ((*(byte *)(*(long *)(uVar1 + 8) + 0x338) & 0x40) != 0)) &&
       ((*(byte *)(uVar1 + 0xec) & 4) == 0)) {
      FUN_ffffffff8023f210(0,0,param_4);
    }
    if (0 < iVar7) {
      do {
        mtx_lock_flags(&DAT_ffffffff83778910,0,0,0);
        iVar7 = iVar7 + -1;
      } while (iVar7 != 0);
    }
    if ((param_2 != &DAT_ffffffff837788f8 && param_2 != (undefined *)0x0) &&
        (param_3 >> 0xd & 1) == 0) {
      pcVar2 = *(code **)(local_40 + 0x20);
      if (10 < ((ulong)((long)&LAB_ffffffff80473070 + -(long)pcVar2) >> 3 | -(long)pcVar2 << 0x3d))
      {
        FUN_ffffffff80658740(&DAT_ffffffff82e3c040,pcVar2);
      }
      (*pcVar2)(param_2,local_38);
    }
    if (iVar3 != -1 && (param_3 & 0x5000) == 0x1000) {
      FUN_ffffffff8076ada0();
    }
  }
  else {
    uVar4 = 0;
    if ((param_3 & 0x2000) != 0 && param_2 != (undefined *)0x0) {
      pcVar2 = *(code **)(local_40 + 0x30);
      if (0x11 < ((ulong)((long)&LAB_ffffffff80474b28 + -(long)pcVar2) >> 3 | -(long)pcVar2 << 0x3d)
         ) {
        FUN_ffffffff80658740(&DAT_ffffffff82e3bfe0,pcVar2);
      }
      (*pcVar2)(param_2);
    }
  }
  return uVar4;
}

