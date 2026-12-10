// ioctl__otpaccess @ ffffffff80e08d90  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4 ioctl__otpaccess(undefined8 param_1,long param_2,uint *param_3)

{
  code *pcVar1;
  long lVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  undefined8 uVar6;
  undefined4 uVar7;
  ulong *in_GS_OFFSET;
  long local_140;
  undefined8 local_138;
  uint uStack_134;
  undefined8 local_130;
  undefined8 local_b8 [16];
  long local_38;
  
  uVar3 = 0;
  local_38 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff83fd3650,0,0,0);
  if (param_2 == 0x41844f02) {
    *param_3 = (uint)DAT_ffffffff81c94190;
  }
  else {
    uVar7 = 0xfffffffd;
    if (param_2 != 0x41844f01) goto LAB_ffffffff80e08f2b;
    local_140 = -1;
    bzero(&stack0xfffffffffffffec8,0x80);
    uVar3 = sceSblServiceSpawn("8002100A",0,0,0,0,1,&local_140);
    if (uVar3 == 0) {
      local_138 = 1;
      local_130 = pmap_kextract(&DAT_ffffffff83fd4000);
      uVar4 = sceSblServiceMailbox(local_140,&stack0xfffffffffffffec8);
      if (uVar4 == 0 && uStack_134 == 0) {
        memcpy(param_3,&DAT_ffffffff83fd4000,0x180);
        uVar3 = 0;
      }
      else {
        uVar3 = uStack_134;
        if (uVar4 != 0) {
          uVar3 = uVar4;
        }
      }
    }
    lVar2 = local_140;
    if (local_140 != -1) {
      bzero(local_b8,0x80);
      local_b8[0] = 0xffff;
      iVar5 = sceSblServiceMailbox(lVar2,local_b8,local_b8);
      if (iVar5 == 0) {
        iVar5 = sceSblServiceWaitForExit(lVar2);
        if (iVar5 == 0) goto LAB_ffffffff80e08f21;
        uVar6 = 0x68;
      }
      else {
        uVar6 = 0x60;
      }
      printf("ERROR: %s(%d) ret %d\n","unload_secure_module",uVar6,iVar5);
    }
  }
LAB_ffffffff80e08f21:
  param_3[0x60] = uVar3;
  uVar7 = 0;
LAB_ffffffff80e08f2b:
  if ((DAT_ffffffff83fd3668 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    sx_xunlock();
  }
  else {
    sx_sunlock(&DAT_ffffffff83fd3650,0,0);
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar7;
}

