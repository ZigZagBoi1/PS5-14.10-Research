// ipmicmd_80e2b850 @ ffffffff80e2b850  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80e2b850(uint param_1)

{
  undefined4 uVar1;
  undefined4 uVar2;
  long lVar3;
  code *pcVar4;
  long lVar5;
  undefined8 uVar6;
  long lVar7;
  long *in_GS_OFFSET;
  long local_48;
  long local_40;
  long local_38;
  
  uVar6 = 0x80020016;
  local_38 = __stack_chk_guard;
  if (param_1 < 2) {
    mtx_lock_flags(&DAT_ffffffff83fee0c8,0,0,0);
    if (DAT_ffffffff83fee110 == 2) {
      uVar6 = 0x80020010;
    }
    else if (DAT_ffffffff83fee110 == 1) {
      uVar6 = 0x80020025;
    }
    else {
      if (param_1 != 0) {
        DAT_ffffffff84007120 = 0;
        bzero(&DAT_ffffffff83fee120,0x19000);
        lVar5 = 0xc;
        do {
          *(undefined8 *)(lVar5 + -0x7c011eec) = 0xffffffffffff0fff;
          *(undefined8 *)(lVar5 + -0x7c011ee4) = 0xffffffffffffffff;
          lVar5 = lVar5 + 0x80;
        } while (lVar5 != 0x1900c);
      }
      DAT_ffffffff83fee110 = 1;
      lVar5 = *in_GS_OFFSET;
      lVar3 = *(long *)(lVar5 + 8);
      uVar1 = *(undefined4 *)(lVar5 + 0x9c);
      uVar2 = *(undefined4 *)(lVar3 + 0xbc);
      FUN_ffffffff80cf7160(&local_48);
      lVar7 = (long)DAT_ffffffff84007120;
      (&DAT_ffffffff83fee120)[lVar7 * 0x40] = 0x701;
      (&DAT_ffffffff83fee128)[lVar7 * 0x20] = uVar1;
      (&DAT_ffffffff83fee12c)[lVar7 * 0x20] = uVar2;
      *(undefined4 *)(&DAT_ffffffff83fee122 + lVar7 * 0x40) = 0xffffffff;
      (&DAT_ffffffff83fee126)[lVar7 * 0x40] = 0xffff;
      (&DAT_ffffffff83fee130)[lVar7 * 0x10] = 0;
      (&DAT_ffffffff83fee138)[lVar7 * 0x10] = 0;
      (&DAT_ffffffff83fee140)[lVar7 * 0x10] = local_40 / 1000 + local_48 * 1000000;
      (&DAT_ffffffff83fee148)[lVar7 * 0x80] = 0;
      FUN_ffffffff80b67ac0(&DAT_ffffffff83fee160 + lVar7 * 0x80,lVar3 + 0x5e4,0x20);
      if (lVar5 + 0x294 == 0) {
        (&DAT_ffffffff83fee180)[(long)DAT_ffffffff84007120 * 0x80] = 0;
      }
      else {
        FUN_ffffffff80b67ac0
                  (&DAT_ffffffff83fee180 + (long)DAT_ffffffff84007120 * 0x80,lVar5 + 0x294,0x20);
      }
      DAT_ffffffff84007120 = DAT_ffffffff84007120 + 1;
      uVar6 = 0;
      if (799 < DAT_ffffffff84007120) {
        DAT_ffffffff84007120 = 0;
      }
    }
    mtx_unlock_flags(&DAT_ffffffff83fee0c8,0,0,0);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return uVar6;
}

