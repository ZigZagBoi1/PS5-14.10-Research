// ioctl__av_control @ ffffffff806828b0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__av_control(undefined8 param_1,long param_2,undefined8 param_3,undefined4 param_4,
                 undefined8 param_5)

{
  undefined8 uVar1;
  
  if (param_2 < 0xc00c9a17) {
    if (param_2 < 0xc0049a24) {
      if ((param_2 == 0x80109a28) || (param_2 == 0x80189a26))
      goto switchD_ffffffff80682900_caseD_c0089a12;
      if (param_2 == 0xc0049a1b) goto switchD_ffffffff80682900_caseD_c0089a13;
    }
    else {
      switch(param_2) {
      case 0xc0089a01:
      case 0xc0089a02:
      case 0xc0089a04:
      case 0xc0089a05:
        goto switchD_ffffffff80682900_caseD_c0089a01;
      case 0xc0089a03:
      case 0xc0089a06:
      case 0xc0089a07:
      case 0xc0089a08:
      case 0xc0089a0a:
      case 0xc0089a0b:
      case 0xc0089a0c:
      case 0xc0089a0e:
      case 0xc0089a0f:
      case 0xc0089a10:
      case 0xc0089a11:
      case 0xc0089a16:
      case 0xc0089a17:
      case 0xc0089a18:
      case 0xc0089a19:
      case 0xc0089a1b:
      case 0xc0089a1e:
      case 0xc0089a20:
      case 0xc0089a22:
      case 0xc0089a23:
      case 0xc0089a24:
      case 0xc0089a25:
      case 0xc0089a26:
      case 0xc0089a28:
      case 0xc0089a2a:
      case 0xc0089a2b:
      case 0xc0089a2c:
      case 0xc0089a2d:
      case 0xc0089a2e:
      case 0xc0089a2f:
        break;
      case 0xc0089a09:
        uVar1 = FUN_ffffffff80e60f50(&DAT_ffffffff8376b478,param_1,0xc0089a09);
        return uVar1;
      case 0xc0089a0d:
switchD_ffffffff80682900_caseD_c0089a0d:
        uVar1 = ref_setup_pixelpll_k(&DAT_ffffffff8376b478);
        return uVar1;
      case 0xc0089a12:
      case 0xc0089a1f:
      case 0xc0089a21:
switchD_ffffffff80682900_caseD_c0089a12:
        uVar1 = FUN_ffffffff8090d0c0(&DAT_ffffffff8376b478);
        return uVar1;
      case 0xc0089a13:
      case 0xc0089a14:
      case 0xc0089a15:
      case 0xc0089a1a:
      case 0xc0089a1c:
      case 0xc0089a1d:
switchD_ffffffff80682900_caseD_c0089a13:
        uVar1 = FUN_ffffffff808fe8d0(param_1,param_2,param_3,param_4,param_5);
        return uVar1;
      case 0xc0089a27:
        uVar1 = FUN_ffffffff808004b0(&DAT_ffffffff8376b478,param_1,0xc0089a27);
        return uVar1;
      case 0xc0089a29:
switchD_ffffffff80682900_caseD_c0089a29:
        uVar1 = FUN_ffffffff8096bab0(&DAT_ffffffff8376b478);
        return uVar1;
      case 0xc0089a30:
switchD_ffffffff80682900_caseD_c0089a30:
        uVar1 = FUN_ffffffff80ec3a20(&DAT_ffffffff8376b478);
        return uVar1;
      default:
        if (param_2 == 0xc0049a24) goto switchD_ffffffff80682900_caseD_c0089a12;
        if (param_2 == 0xc0049a2f) goto switchD_ffffffff80682900_caseD_c0089a29;
      }
    }
  }
  else {
    if (param_2 < 0xc0189a0f) {
      switch(param_2) {
      case 0xc0109a07:
      case 0xc0109a08:
      case 0xc0109a09:
      case 0xc0109a0a:
      case 0xc0109a0b:
      case 0xc0109a0c:
      case 0xc0109a0d:
      case 0xc0109a0f:
      case 0xc0109a10:
      case 0xc0109a11:
      case 0xc0109a12:
      case 0xc0109a13:
      case 0xc0109a14:
      case 0xc0109a15:
      case 0xc0109a17:
      case 0xc0109a1a:
      case 0xc0109a1b:
      case 0xc0109a1c:
      case 0xc0109a1d:
      case 0xc0109a1e:
      case 0xc0109a1f:
      case 0xc0109a21:
      case 0xc0109a22:
      case 0xc0109a24:
      case 0xc0109a25:
      case 0xc0109a26:
      case 0xc0109a27:
      case 0xc0109a28:
      case 0xc0109a29:
      case 0xc0109a2a:
      case 0xc0109a2b:
      case 0xc0109a2e:
      case 0xc0109a2f:
      case 0xc0109a30:
        goto switchD_ffffffff80682900_caseD_c0089a03;
      case 0xc0109a0e:
        goto switchD_ffffffff80682900_caseD_c0089a0d;
      case 0xc0109a16:
      case 0xc0109a19:
        goto switchD_ffffffff80682900_caseD_c0089a13;
      case 0xc0109a20:
      case 0xc0109a23:
      case 0xc0109a2c:
      case 0xc0109a2d:
      case 0xc0109a32:
      case 0xc0109a33:
        goto switchD_ffffffff80682900_caseD_c0089a12;
      case 0xc0109a31:
        goto switchD_ffffffff80682900_caseD_c0089a30;
      default:
        if (param_2 != 0xc00c9a17) {
          if (param_2 == 0xc00c9a1e) {
            uVar1 = FUN_ffffffff80dce560(&DAT_ffffffff8376b478,param_1,0xc00c9a1e);
            return uVar1;
          }
          return 0x16;
        }
      case 0xc0109a06:
      case 0xc0109a18:
switchD_ffffffff80682900_caseD_c0089a01:
        uVar1 = FUN_ffffffff80481250(&DAT_ffffffff8376b478);
        return uVar1;
      }
    }
    if (param_2 < 0xc0209a07) {
      if ((param_2 - 0xc0189a0fU < 0x1d) &&
         ((0x18480003UL >> (param_2 - 0xc0189a0fU & 0x3f) & 1) != 0))
      goto switchD_ffffffff80682900_caseD_c0089a12;
    }
    else {
      if (param_2 == 0xc0389a2e) goto switchD_ffffffff80682900_caseD_c0089a29;
      if (param_2 == 0xc0209a11) goto switchD_ffffffff80682900_caseD_c0089a12;
      if (param_2 == 0xc0209a07) goto switchD_ffffffff80682900_caseD_c0089a01;
    }
  }
switchD_ffffffff80682900_caseD_c0089a03:
  return 0x16;
}

