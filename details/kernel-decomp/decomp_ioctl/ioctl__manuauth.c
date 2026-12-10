// ioctl__manuauth @ ffffffff80654780  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg */

undefined8 ioctl__manuauth(undefined8 param_1,long param_2,undefined8 *param_3)

{
  undefined4 uVar1;
  undefined4 uVar2;
  code *pcVar3;
  undefined1 uVar4;
  int iVar5;
  undefined8 uVar6;
  ulong *in_GS_OFFSET;
  long local_40;
  long local_38;
  
  iVar5 = 0;
  local_38 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff8373b298,0,0,0);
  switch(param_2) {
  case 0xc0184d03:
    uVar4 = *(undefined1 *)param_3;
    uVar6 = 0;
LAB_ffffffff806549be:
    iVar5 = FUN_ffffffff80654bc0(uVar4,uVar6);
    break;
  case 0xc0184d04:
    iVar5 = -0x28;
    if (DAT_ffffffff81d02888 == -1) {
      iVar5 = sceSblServiceSpawn("8002100B",0,0,0,0,1,&DAT_ffffffff81d02888);
      if (iVar5 != 0) goto LAB_ffffffff80654b1a;
      iVar5 = _sceSblManuAuthSmGetManuMode(param_3,DAT_ffffffff81d02888);
LAB_ffffffff80654b59:
      FUN_ffffffff80654d00();
    }
    break;
  case 0xc0184d05:
    uVar4 = FUN_ffffffff80a7dc20();
    *(undefined1 *)param_3 = uVar4;
    break;
  case 0xc0184d06:
    iVar5 = -0x28;
    if (DAT_ffffffff81d02888 == -1) {
      uVar6 = param_3[1];
      uVar1 = *(undefined4 *)((long)param_3 + 4);
      uVar2 = *(undefined4 *)(param_3 + 2);
      iVar5 = sceSblServiceSpawn("8002100B",0,0,0,0,1,&DAT_ffffffff81d02888);
      if (iVar5 == 0) {
        iVar5 = FUN_ffffffff804a90d0(DAT_ffffffff81d02888,uVar1,uVar6,uVar2);
        goto LAB_ffffffff80654b59;
      }
LAB_ffffffff80654b1a:
      printf("ERROR: %s(%d) sceSblServiceSpanw %d\n","load_secure_module",0x59,iVar5);
    }
    break;
  case 0xc0184d07:
    iVar5 = -0x28;
    if (DAT_ffffffff81d02888 == -1) {
      uVar6 = param_3[1];
      uVar1 = *(undefined4 *)((long)param_3 + 4);
      uVar2 = *(undefined4 *)(param_3 + 2);
      iVar5 = sceSblServiceSpawn("8002100B",0,0,0,0,1,&DAT_ffffffff81d02888);
      if (iVar5 != 0) goto LAB_ffffffff80654b1a;
      iVar5 = FUN_ffffffff804a92d0(DAT_ffffffff81d02888,uVar1,uVar6,uVar2,&local_40);
      FUN_ffffffff80654d00();
      if (((iVar5 == 0) && (iVar5 = 0, *(int *)((long)param_3 + 4) == 0)) && (local_40 < 0x4effa200)
         ) {
        printf("ERROR: %s(%d) invalid date %ld\n","manuauth_ioctl",0x178);
        iVar5 = -0x22;
      }
    }
    break;
  case 0xc0184d08:
    iVar5 = -0x28;
    if (DAT_ffffffff81d02888 == -1) {
      uVar6 = *param_3;
      iVar5 = sceSblServiceSpawn("8002100B",0,0,0,0,1,&DAT_ffffffff81d02888);
      if (iVar5 == 0) {
        iVar5 = _sceSblManuAuthSmSetManuExpire(uVar6,DAT_ffffffff81d02888);
        goto LAB_ffffffff80654b59;
      }
      goto LAB_ffffffff80654b1a;
    }
    break;
  case 0xc0184d09:
    iVar5 = -0x28;
    if (DAT_ffffffff81d02888 == -1) {
      iVar5 = sceSblServiceSpawn("8002100B",0,0,0,0,1,&DAT_ffffffff81d02888);
      if (iVar5 == 0) {
        iVar5 = _sceSblManuAuthSmGetManuExpire(param_3,DAT_ffffffff81d02888);
        goto LAB_ffffffff80654b59;
      }
      goto LAB_ffffffff80654b1a;
    }
    break;
  case 0xc0184d0a:
    iVar5 = FUN_ffffffff807ae810();
    if (iVar5 != 0) {
      uVar4 = *(undefined1 *)param_3;
      uVar6 = 1;
      goto LAB_ffffffff806549be;
    }
    iVar5 = -0x7ff0eed8;
    break;
  case 0xc0184d0b:
    iVar5 = -0x28;
    if (DAT_ffffffff81d02888 == -1) {
      uVar6 = param_3[1];
      uVar1 = *(undefined4 *)((long)param_3 + 4);
      uVar2 = *(undefined4 *)(param_3 + 2);
      iVar5 = sceSblServiceSpawn("8002100B",0,0,0,0,1,&DAT_ffffffff81d02888);
      if (iVar5 == 0) {
        iVar5 = FUN_ffffffff804a92f0(DAT_ffffffff81d02888,uVar1,uVar6,uVar2);
        goto LAB_ffffffff80654b59;
      }
      goto LAB_ffffffff80654b1a;
    }
    break;
  case 0xc0184d0c:
    iVar5 = -0x28;
    if (DAT_ffffffff81d02888 == -1) {
      uVar6 = param_3[1];
      uVar1 = *(undefined4 *)((long)param_3 + 4);
      uVar2 = *(undefined4 *)(param_3 + 2);
      iVar5 = sceSblServiceSpawn("8002100B",0,0,0,0,1,&DAT_ffffffff81d02888);
      if (iVar5 == 0) {
        iVar5 = FUN_ffffffff804a9310(DAT_ffffffff81d02888,uVar1,uVar6,uVar2);
        goto LAB_ffffffff80654b59;
      }
      goto LAB_ffffffff80654b1a;
    }
    break;
  default:
    if (1 < param_2 - 0x40184d01U) {
      uVar6 = 0xfffffffd;
      goto LAB_ffffffff80654b67;
    }
  }
  *(int *)((long)param_3 + 0x14) = iVar5;
  uVar6 = 0;
LAB_ffffffff80654b67:
  if ((DAT_ffffffff8373b2b0 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    sx_xunlock();
  }
  else {
    sx_sunlock(&DAT_ffffffff8373b298,0,0);
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar6;
}

