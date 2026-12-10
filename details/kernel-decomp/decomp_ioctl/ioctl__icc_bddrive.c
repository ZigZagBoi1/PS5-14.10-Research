// ioctl__icc_bddrive @ ffffffff809e6b00  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__icc_bddrive(undefined8 param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  undefined8 uVar3;
  ushort uVar4;
  undefined1 uVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  undefined1 local_818;
  undefined1 local_817;
  undefined2 local_816;
  undefined2 local_810;
  byte local_80c;
  undefined1 local_80b;
  ushort local_80a;
  long local_28;
  
  local_28 = __stack_chk_guard;
  uVar3 = 0x19;
  if (param_2 < 0x4002c401) {
    if (param_2 == 0x2000c403) {
      uVar3 = FUN_ffffffff809e60a0();
      return uVar3;
    }
    if (param_2 != 0x4001c404) goto LAB_ffffffff809e6ebe;
    iVar2 = FUN_ffffffff808116e0(*(undefined8 *)(param_5 + 0x140));
    if (iVar2 == 0) {
      uVar5 = 0;
      FUN_ffffffff806a4090(&local_818,0,0x7f0);
      if (DAT_ffffffff83c74ad8 == 0) {
        iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0x4e);
        uVar3 = 6;
        if (iVar2 != 0) {
          uVar3 = 0;
        }
      }
      else {
        local_817 = 0x15;
        local_816 = 2;
        local_810 = 0x20;
        uVar3 = FUN_ffffffff80c52440(&local_818,&local_818);
        if ((int)uVar3 == 0) {
          uVar3 = 0;
          uVar5 = (undefined1)local_80a;
        }
      }
    }
    else {
      FUN_ffffffff806a4090(&local_818,0,0x7f0);
      local_817 = 0x15;
      local_816 = 2;
      local_810 = 0x20;
      uVar3 = FUN_ffffffff80c52440(&local_818,&local_818);
      uVar5 = (undefined1)local_80a;
    }
    if ((int)uVar3 != 0) goto LAB_ffffffff809e6ebe;
    *(undefined1 *)param_3 = uVar5;
  }
  else {
    uVar4 = 0xc405;
    if (param_2 == 0x8002c405) {
      uVar8 = *param_3;
      iVar2 = FUN_ffffffff808116e0(*(undefined8 *)(param_5 + 0x140));
      bVar6 = (byte)(uVar8 >> 8);
      if (iVar2 == 0) {
        FUN_ffffffff806a4090(&local_818,0,0x7f0);
        if (1 < bVar6) {
          uVar3 = 0x16;
          if ((ushort)((ushort)uVar8 >> 8) - 2 < 2) goto LAB_ffffffff809e6ebe;
LAB_ffffffff809e6e10:
          uVar3 = 6;
          goto LAB_ffffffff809e6ebe;
        }
        if (DAT_ffffffff83c74ad8 == 0) {
          iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0x4e);
          uVar3 = 6;
          if (iVar2 != 0) {
            uVar3 = 0;
          }
          goto LAB_ffffffff809e6ebe;
        }
      }
      else {
        FUN_ffffffff806a4090(&local_818,0,0x7f0);
        if (1 < bVar6) {
          if (1 < bVar6 - 2) goto LAB_ffffffff809e6e10;
          uVar3 = 0x2d;
          if (DAT_ffffffff83c74b08 != '\x01') goto LAB_ffffffff809e6ebe;
        }
      }
      local_817 = 0x15;
      local_816 = 3;
      local_810 = 0x20;
      local_80b = (undefined1)uVar8;
      local_80c = bVar6;
      uVar3 = FUN_ffffffff80c52440(&local_818,&local_818);
      goto LAB_ffffffff809e6ebe;
    }
    if (param_2 == 0x4004c402) {
      if (DAT_ffffffff83c74ad8 == 0) {
        iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0x4e);
        uVar8 = 1;
        if (iVar2 == 0) goto LAB_ffffffff809e6e10;
      }
      else {
        bzero(&local_818,0x7f0);
        local_817 = 0x15;
        local_816 = 0;
        local_810 = 0x20;
        uVar3 = FUN_ffffffff80c52440(&local_818,&local_818);
        if ((int)uVar3 != 0) goto LAB_ffffffff809e6ebe;
        uVar8 = local_80a >> 9 & 1;
      }
      iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0x91);
      uVar3 = 0;
      if (iVar2 != 0) {
        uVar8 = 0;
      }
      *param_3 = uVar8;
      goto LAB_ffffffff809e6ebe;
    }
    if (param_2 != 0x4002c401) goto LAB_ffffffff809e6ebe;
    iVar2 = FUN_ffffffff808116e0(*(undefined8 *)(param_5 + 0x140));
    if (iVar2 == 0) {
      if (DAT_ffffffff83c74ad8 == 0) {
        iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0x4e);
        uVar7 = 0x300;
        if (iVar2 != 0) goto LAB_ffffffff809e6e9a;
        uVar3 = 6;
      }
      else {
        bzero(&local_818,0x7f0);
        local_817 = 0x15;
        local_816 = 0;
        local_810 = 0x20;
        uVar3 = FUN_ffffffff80c52440(&local_818,&local_818);
        if ((int)uVar3 == 0) {
          uVar7 = local_80a;
LAB_ffffffff809e6e9a:
          iVar2 = maybe_nvme_ctrlr_cmd_identify_controller(0x91);
          uVar4 = uVar7 & 0xfdff;
          if (iVar2 == 0) {
            uVar4 = uVar7;
          }
          uVar3 = 0;
        }
      }
    }
    else {
      FUN_ffffffff806a4090(&local_818,0,0x7f0);
      local_817 = 0x15;
      local_810 = 0x20;
      uVar3 = FUN_ffffffff80c52440(&local_818,&local_818);
      uVar4 = local_80a;
    }
    if ((int)uVar3 != 0) goto LAB_ffffffff809e6ebe;
    *(ushort *)param_3 = uVar4;
  }
  uVar3 = 0;
LAB_ffffffff809e6ebe:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

