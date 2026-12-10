// ioctl__otpctrl @ ffffffff80c67320  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4 ioctl__otpctrl(undefined8 param_1,long param_2,undefined8 *param_3)

{
  code *pcVar1;
  undefined4 uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  undefined8 uVar6;
  undefined4 uVar7;
  undefined8 *in_GS_OFFSET;
  undefined8 local_1040;
  undefined8 local_1038 [512];
  long local_38;
  
  local_38 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff83e300e8,0,0,0);
  if (param_2 == 0xc0284f04) {
    local_1038[0] = 0xffffffffffffffff;
    uVar4 = FUN_ffffffff8079c710(local_1038);
    if (uVar4 != 0) {
LAB_ffffffff80c6758e:
      uVar6 = 0x151;
      goto LAB_ffffffff80c675a1;
    }
    uVar4 = _sceSblOtpCtrlSmSetForceOcf(local_1038[0]);
    uVar5 = _sceSblOtpCtrlSmExit(local_1038[0]);
    if (uVar5 != 0) {
      printf("ERROR: %s(%d) smexit:%d\n","setForceOcf",0x10d,uVar5);
      uVar4 = uVar5;
      goto LAB_ffffffff80c6758e;
    }
    if (uVar4 != 0) goto LAB_ffffffff80c6758e;
LAB_ffffffff80c67674:
    uVar4 = 0;
  }
  else {
    if (param_2 == 0xc0284f03) {
      local_1038[0] = 0xffffffffffffffff;
      uVar4 = FUN_ffffffff8079c710(local_1038);
      if (uVar4 == 0) {
        uVar4 = _sceSblOtpCtrlSmClearFlag(local_1038[0]);
        uVar5 = _sceSblOtpCtrlSmExit(local_1038[0]);
        if (uVar5 == 0) {
          if (uVar4 == 0) goto LAB_ffffffff80c67674;
        }
        else {
          printf("ERROR: %s(%d) smexit:%d\n","clearFlag",0xfa,uVar5);
          uVar4 = uVar5;
        }
      }
      uVar6 = 0x147;
LAB_ffffffff80c675a1:
      printf("ERROR: %s(%d) ocf result %d\n","otpctrl_ioctl_nolock",uVar6,uVar4);
      if (uVar4 < 0xffffff01) {
        printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x40,uVar4);
        goto LAB_ffffffff80c675dd;
      }
    }
    else {
      uVar7 = 0xfffffffd;
      if (param_2 != 0xc0284f01) goto LAB_ffffffff80c675e4;
      uVar7 = 0;
      FUN_ffffffff806a4090(local_1038,0,0x1000);
      uVar4 = *(uint *)(param_3 + 1);
      uVar2 = 0x800f1516;
      if (0x1000 < uVar4) {
LAB_ffffffff80c67406:
        *(undefined4 *)(param_3 + 4) = uVar2;
        goto LAB_ffffffff80c675e4;
      }
      uVar6 = *param_3;
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar3 = copyin(uVar6,local_1038,uVar4);
      if (iVar3 != 0) {
        printf("ERROR: %s(%d) copyin fail\n","otpctrl_ioctl_nolock",0x137);
        uVar2 = 0x800f150e;
        goto LAB_ffffffff80c67406;
      }
      if ((int)local_1038[0] == -0x178d759c) {
        uVar7 = *(undefined4 *)(param_3 + 1);
        local_1040 = 0xffffffffffffffff;
        uVar4 = FUN_ffffffff8079c710(&local_1040);
        if (uVar4 == 0) {
          uVar4 = _sceSblOtpCtrlSmSetOcf(local_1038,uVar7,local_1040);
          uVar5 = _sceSblOtpCtrlSmExit(local_1040);
          if (uVar5 == 0) {
            if (uVar4 == 0) goto LAB_ffffffff80c67674;
          }
          else {
            printf("ERROR: %s(%d) smexit:%d\n","setOcf",0xe7,uVar5);
            uVar4 = uVar5;
          }
        }
        uVar6 = 0x13d;
        goto LAB_ffffffff80c675a1;
      }
      printf("ERROR: %s(%d) ocf magic invalid.\n","checkHeader",0xcd);
      uVar4 = 0xffffffdd;
      printf("ERROR: %s(%d) ocf result %d\n","otpctrl_ioctl_nolock",0x13d,0xffffffdd);
    }
    uVar4 = -uVar4 | 0x800f1500;
  }
LAB_ffffffff80c675dd:
  *(uint *)(param_3 + 4) = uVar4;
  uVar7 = 0;
LAB_ffffffff80c675e4:
  sx_xunlock(&DAT_ffffffff83e300e8,0,0);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar7;
}

