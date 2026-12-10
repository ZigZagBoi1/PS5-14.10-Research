// ioctl__scanin @ ffffffff80a44b20  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg */

ulong ioctl__scanin(undefined8 param_1,long param_2,undefined4 *param_3,undefined8 param_4,
                   long param_5)

{
  int iVar1;
  uint uVar2;
  ulong uVar3;
  
  FUN_ffffffff80edddb0(7,"[SCANIN:D][%s:%d] \n","scanin_ioctl",0x97);
  iVar1 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar1 == 1) {
    if (param_2 < 0x80089e09) {
      if (param_2 == 0x40789e0a) {
        FUN_ffffffff80edddb0
                  (7,"[SCANIN:D][%s:%d] SCE_SYS_DCE_SCANIN_IOCTL_DEBUG_GET_BUFFER_STATUS\n",
                   "scanin_ioctl",0xd2);
        uVar3 = FUN_ffffffff8099aee0(param_3);
        return uVar3;
      }
      if (param_2 == 0x80049e05) {
        FUN_ffffffff80edddb0
                  (7,"[SCANIN:D][%s:%d] SCE_SYS_DCE_SCANIN_IOCTL_UNSET_BUFMGR\n","scanin_ioctl",0xaf
                  );
        uVar3 = dce_scanin_unset_bufmgr_impl(param_3);
        DAT_ffffffff83cb8e30 = 0;
        return uVar3;
      }
      if (param_2 == 0x80089e08) {
        FUN_ffffffff80edddb0
                  (7,"[SCANIN:D][%s:%d] SCE_SYS_DCE_SCANIN_IOCTL_DEBUG_SET_BUFFER_LOCK\n",
                   "scanin_ioctl",0xc4);
        uVar3 = FUN_ffffffff8099ade0(*param_3,param_3[1]);
        return uVar3;
      }
    }
    else {
      if (param_2 == 0x80089e09) {
        FUN_ffffffff80edddb0
                  (7,"[SCANIN:D][%s:%d] SCE_SYS_DCE_SCANIN_IOCTL_DEBUG_SET_BUFFER_UNLOCK\n",
                   "scanin_ioctl",0xcb);
        uVar3 = FUN_ffffffff8099ae60(*param_3,param_3[1]);
        return uVar3;
      }
      if (param_2 == 0xc0209e07) {
        FUN_ffffffff80edddb0
                  (7,"[SCANIN:D][%s:%d] SCE_SYS_DCE_SCANIN_IOCTL_EXEC_COMMAND\n","scanin_ioctl",0xbb
                  );
        uVar3 = FUN_ffffffff80999c10(param_3);
        return uVar3;
      }
      if (param_2 == 0x84b89e04) {
        FUN_ffffffff80edddb0
                  (7,"[SCANIN:D][%s:%d] SCE_SYS_DCE_SCANIN_IOCTL_SETUP_BUFMGR\n","scanin_ioctl",0xa4
                  );
        uVar2 = FUN_ffffffff80998d70(param_5,param_3);
        if (uVar2 == 0) {
          return 0;
        }
        DAT_ffffffff83cb8e30 = *(undefined8 *)(param_5 + 8);
        return (ulong)uVar2;
      }
    }
    FUN_ffffffff80edddb0
              (3,"[SCANIN:E][%s:%d] Unsupported ioctl command: %lx\n","scanin_ioctl",0xda,param_2);
  }
  return 0x16;
}

