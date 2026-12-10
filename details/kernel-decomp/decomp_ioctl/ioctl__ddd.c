// ioctl__ddd @ ffffffff80dcde20  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg | other evidence: ddd_ioctl (cdevsw) */

undefined8
ioctl__ddd(undefined8 param_1,undefined8 param_2,long param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  char *pcVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  undefined8 *in_GS_OFFSET;
  undefined4 local_2bc;
  undefined8 local_2b8;
  undefined8 local_2b0;
  undefined1 local_2a8 [224];
  undefined8 local_1c8;
  undefined8 local_1c0;
  long local_30;
  
  local_30 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff83fcfa00,0,0,0);
  iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar2 == 0) {
    uVar5 = 1;
    goto LAB_ffffffff80dce4b6;
  }
  switch(param_2) {
  case 0xc0284401:
    uVar3 = FUN_ffffffff80708ec0(&DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) {
      uVar5 = 0x69;
      goto LAB_ffffffff80dce233;
    }
    local_1c0 = 0;
    local_1c8 = 0;
    uVar3 = _sceSblDddSmGetPairingNonce(&local_1c8,DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) {
LAB_ffffffff80dce421:
      _sceSblDddSmExit(DAT_ffffffff83fcf9f0);
      goto joined_r0xffffffff80dce244;
    }
    iVar2 = FUN_ffffffff80dce510(&local_1c8,*(undefined8 *)(param_3 + 0x18),0x10);
    _sceSblDddSmExit(DAT_ffffffff83fcf9f0);
    uVar3 = 0x800f0e0c;
    if (iVar2 == 0) goto LAB_ffffffff80dce4ef;
LAB_ffffffff80dce492:
    printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x42,uVar3);
    break;
  case 0xc0284402:
    uVar5 = *(undefined8 *)(param_3 + 8);
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar2 = copyin(uVar5,local_2a8,0xe0);
    if (iVar2 == 0) {
      uVar3 = FUN_ffffffff80708ec0(&DAT_ffffffff83fcf9f0);
      if (uVar3 == 0) {
        uVar3 = _sceSblDddSmGetRegisterRequest(local_2a8,&local_1c8,DAT_ffffffff83fcf9f0);
        if (uVar3 == 0) {
          iVar2 = FUN_ffffffff80dce510(&local_1c8,*(undefined8 *)(param_3 + 0x18),400);
          if (iVar2 == 0) goto LAB_ffffffff80dce4e3;
          uVar5 = 0x99;
LAB_ffffffff80dce479:
          printf("ERROR: %s(%d) copyout error\n","ddd_ioctl_nolock",uVar5);
          _sceSblDddSmExit(DAT_ffffffff83fcf9f0);
          uVar3 = 0x800f140c;
          goto LAB_ffffffff80dce492;
        }
        goto LAB_ffffffff80dce421;
      }
      uVar5 = 0x8c;
      goto LAB_ffffffff80dce233;
    }
    pcVar4 = "ERROR: %s(%d) copyin fail\n";
    uVar5 = 0x85;
LAB_ffffffff80dcdfef:
    printf(pcVar4,"ddd_ioctl_nolock",uVar5);
    uVar3 = 0x800f140e;
    break;
  case 0xc0284403:
    uVar5 = *(undefined8 *)(param_3 + 8);
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar2 = copyin(uVar5,&local_1c8,0x160);
    if (iVar2 != 0) {
      pcVar4 = "ERROR: %s(%d) copyin fail\n";
      uVar5 = 0xa8;
      goto LAB_ffffffff80dcdfef;
    }
    uVar3 = FUN_ffffffff80708ec0(&DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) {
      uVar5 = 0xaf;
      goto LAB_ffffffff80dce233;
    }
    uVar3 = _sceSblDddSmCheckRegisterResponse2(&local_1c8,DAT_ffffffff83fcf9f0);
LAB_ffffffff80dce3ae:
    _sceSblDddSmExit(DAT_ffffffff83fcf9f0);
    if (0xffffff00 < uVar3) {
      uVar3 = 0x800f1400 - uVar3;
      break;
    }
    if (uVar3 == 0) goto LAB_ffffffff80dce4ef;
    printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x42,uVar3);
    *(uint *)(param_3 + 0x20) = uVar3;
    goto LAB_ffffffff80dce4b3;
  case 0xc0284404:
    uVar3 = FUN_ffffffff80708ec0(&DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) {
      uVar5 = 0xc1;
      goto LAB_ffffffff80dce233;
    }
    uVar3 = _sceSblDddSmGetDeleteRequest(&local_1c8,DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) goto LAB_ffffffff80dce421;
    iVar2 = FUN_ffffffff80dce510(&local_1c8,*(undefined8 *)(param_3 + 0x18),0x110);
    if (iVar2 != 0) {
      uVar5 = 0xcd;
      goto LAB_ffffffff80dce479;
    }
LAB_ffffffff80dce4e3:
    _sceSblDddSmExit(DAT_ffffffff83fcf9f0);
LAB_ffffffff80dce4ef:
    uVar3 = 0;
    break;
  case 0xc0284405:
    uVar5 = *(undefined8 *)(param_3 + 8);
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar2 = copyin(uVar5,&local_1c8,0x40);
    if (iVar2 != 0) {
      pcVar4 = "ERROR: %s(%d) delete copyin fail\n";
      uVar5 = 0xdc;
      goto LAB_ffffffff80dcdfef;
    }
    uVar3 = FUN_ffffffff80708ec0(&DAT_ffffffff83fcf9f0);
    if (uVar3 == 0) {
      uVar3 = _sceSblDddSmCheckDeleteResponse(&local_1c8,DAT_ffffffff83fcf9f0);
      goto LAB_ffffffff80dce3ae;
    }
    uVar5 = 0xe3;
LAB_ffffffff80dce233:
    printf("ERROR: %s(%d) smstart %d\n","ddd_ioctl_nolock",uVar5,uVar3);
joined_r0xffffffff80dce244:
    if (uVar3 < 0xffffff01) goto LAB_ffffffff80dce492;
    *(uint *)(param_3 + 0x20) = -0x7ff0ec00 - uVar3;
    goto LAB_ffffffff80dce4b3;
  case 0xc0284406:
    if (*(uint *)(param_3 + 4) < 0xe0) {
      puVar6 = (undefined8 *)0x0;
    }
    else {
      uVar5 = *(undefined8 *)(param_3 + 8);
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      puVar6 = &local_1c8;
      iVar2 = copyin(uVar5,puVar6,0xe0);
      if (iVar2 != 0) {
        uVar5 = 0;
        printf("ERROR: %s(%d) copyin fail\n","ddd_ioctl_nolock",0xfa);
        *(undefined4 *)(param_3 + 0x20) = 0x800f140e;
        goto LAB_ffffffff80dce4b6;
      }
    }
    uVar3 = FUN_ffffffff80708ec0(&DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) {
      uVar5 = 0;
      printf("ERROR: %s(%d) smstart %d\n","ddd_ioctl_nolock",0x103,uVar3);
      if (uVar3 < 0xffffff01) {
        uVar5 = 0;
        printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x42,uVar3);
        *(uint *)(param_3 + 0x20) = uVar3;
      }
      else {
        *(uint *)(param_3 + 0x20) = -0x7ff0ec00 - uVar3;
      }
      goto LAB_ffffffff80dce4b6;
    }
    local_2bc = 0xff;
    local_2b0 = 0;
    local_2b8 = 0;
    uVar3 = _sceSblDddSmGetPairingStatus
                      (puVar6,&local_2bc,local_2a8,&local_2b8,DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) goto LAB_ffffffff80dce421;
    uVar3 = 0;
    printf("INFO1: %s(%d) status %u, npenv: %s\n","ddd_ioctl_nolock",0x112,local_2bc,&local_2b8);
    iVar2 = FUN_ffffffff80dce510(&local_2bc,*(undefined8 *)(param_3 + 0x18),4);
    if (iVar2 != 0) {
      uVar5 = 0x114;
      goto LAB_ffffffff80dce479;
    }
    _sceSblDddSmExit(DAT_ffffffff83fcf9f0);
    break;
  case 0xc0284407:
    uVar3 = FUN_ffffffff80708ec0(&DAT_ffffffff83fcf9f0);
    if (uVar3 != 0) {
      uVar5 = 0x122;
      goto LAB_ffffffff80dce233;
    }
    uVar3 = _sceSblDddSmDeleteForce(DAT_ffffffff83fcf9f0);
    _sceSblDddSmExit(DAT_ffffffff83fcf9f0);
    if (uVar3 < 0xffffff01) {
      if (uVar3 == 0) {
        uVar3 = 0;
      }
      else {
        printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x42,uVar3);
      }
    }
    else {
      uVar3 = 0x800f1400 - uVar3;
    }
    *(uint *)(param_3 + 0x20) = uVar3;
    goto LAB_ffffffff80dce4b3;
  default:
    uVar5 = 0xfffffffd;
    goto LAB_ffffffff80dce4b6;
  }
  *(uint *)(param_3 + 0x20) = uVar3;
LAB_ffffffff80dce4b3:
  uVar5 = 0;
LAB_ffffffff80dce4b6:
  sx_xunlock(&DAT_ffffffff83fcfa00,0,0);
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar5;
}

