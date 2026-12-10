// ioctl__rng @ ffffffff80aaa7f0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__rng(undefined8 param_1,long param_2,undefined4 *param_3)

{
  code *pcVar1;
  undefined8 uVar2;
  bool bVar3;
  undefined8 local_58 [4];
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (param_2 == 0x40445301) {
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 1,local_58,8);
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 3,local_58,8);
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 5,local_58,8);
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 7,local_58,8);
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 9,local_58,8);
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 0xb,local_58,8);
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 0xd,local_58,8);
    do {
      local_58[0] = rdrand();
      bVar3 = (bool)rdrandIsValid();
    } while (!bVar3);
    memcpy(param_3 + 0xf,local_58,8);
    *param_3 = 0;
  }
  else {
    uVar2 = 0xfffffffd;
    if (param_2 != 0x40445302) goto LAB_ffffffff80aaa9f2;
    mtx_lock_flags(&DAT_ffffffff83d85ea0,0,0,0);
    bzero(local_58,0x14);
    FUN_ffffffff80e0fc00(local_58,&DAT_ffffffff83d85eb0,&DAT_ffffffff83d85ee0);
    memcpy(param_3 + 1,local_58,0x14);
    FUN_ffffffff80e0fc00(local_58,&DAT_ffffffff83d85eb0,&DAT_ffffffff83d85ee0);
    memcpy(param_3 + 6,local_58,0x14);
    FUN_ffffffff80e0fc00(local_58,&DAT_ffffffff83d85eb0,&DAT_ffffffff83d85ee0);
    memcpy(param_3 + 0xb,local_58,0x14);
    FUN_ffffffff80e0fc00(local_58,&DAT_ffffffff83d85eb0,&DAT_ffffffff83d85ee0);
    memcpy(param_3 + 0x10,local_58,4);
    *param_3 = 0;
    mtx_unlock_flags(&DAT_ffffffff83d85ea0,0,0,0);
  }
  uVar2 = 0;
LAB_ffffffff80aaa9f2:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar2;
}

