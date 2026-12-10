// ioctl__auditpipe @ ffffffff8074f430  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__auditpipe(undefined8 param_1,long param_2,uint *param_3)

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  undefined8 uVar4;
  uint *local_30;
  long local_28;
  
  local_28 = __stack_chk_guard;
  uVar4 = FUN_ffffffff806a4c60(&local_30);
  if ((int)uVar4 != 0) goto switchD_ffffffff8074f4a6_default;
  uVar4 = 0x19;
  if (param_2 < 0x40084164) {
    if (0x4004667a < param_2) {
      if (param_2 < 0x40084106) {
        if (param_2 == 0x4004667b) {
          uVar3 = FUN_ffffffff80939c10(local_30 + 0x16);
          *param_3 = uVar3;
          goto LAB_ffffffff8074f857;
        }
        if (param_2 != 0x4004667f) goto switchD_ffffffff8074f4a6_default;
        mtx_lock_flags(local_30 + 0x1e,0,0,0);
        *param_3 = local_30[0x2e] - local_30[0x2f];
      }
      else if (param_2 == 0x40084106) {
        mtx_lock_flags(local_30 + 0x1e,0,0,0);
        *(undefined8 *)param_3 = *(undefined8 *)(local_30 + 0x37);
      }
      else {
        if (param_2 != 0x40084108) goto switchD_ffffffff8074f4a6_default;
        mtx_lock_flags(local_30 + 0x1e,0,0,0);
        *(undefined8 *)param_3 = *(undefined8 *)(local_30 + 0x39);
      }
      goto LAB_ffffffff8074f848;
    }
    switch(param_2) {
    case 0x40044101:
      *param_3 = local_30[0x2c];
      break;
    case 0x40044102:
      *param_3 = local_30[0x2d];
      break;
    case 0x40044103:
    case 0x40044106:
    case 0x40044107:
    case 0x40044108:
    case 0x40044109:
    case 0x4004410a:
    case 0x4004410b:
    case 0x4004410c:
    case 0x4004410d:
    case 0x4004410f:
    case 0x40044110:
      goto switchD_ffffffff8074f4a6_default;
    case 0x40044104:
      *param_3 = 1;
      break;
    case 0x40044105:
      *param_3 = 0x400;
      break;
    case 0x4004410e:
      mtx_lock_flags(local_30 + 0x1e,0,0,0);
      *param_3 = local_30[0x36];
      goto LAB_ffffffff8074f848;
    case 0x40044111:
      *param_3 = 0x7fff;
      break;
    default:
      if (param_2 == 0x2000410d) {
        FUN_ffffffff807500e0(local_30);
      }
      else {
        if (param_2 != 0x20004110) goto switchD_ffffffff8074f4a6_default;
        iVar2 = sx_xlock(local_30 + 0x20,0x40,0,0);
        uVar4 = 4;
        if (iVar2 != 0) goto switchD_ffffffff8074f4a6_default;
        mtx_lock_flags(local_30 + 0x1e,0,0,0);
        FUN_ffffffff8074fcf0(local_30);
        mtx_unlock_flags(local_30 + 0x1e,0,0,0);
        sx_xunlock(local_30 + 0x20,0,0);
      }
    }
  }
  else {
    if (param_2 < 0x8004410f) {
      if (param_2 < 0x400c410a) {
        switch(param_2) {
        case 0x40084164:
          *param_3 = local_30[0x30];
          break;
        case 0x40084165:
          *param_3 = local_30[0x32];
          break;
        case 0x40084166:
          *param_3 = local_30[0x34];
          break;
        case 0x40084167:
          *param_3 = 0;
          break;
        default:
          goto switchD_ffffffff8074f4a6_default;
        }
      }
      else {
        if (param_2 == 0x400c410a) {
          uVar4 = FUN_ffffffff8074fe30(local_30,*param_3,param_3 + 1);
          goto switchD_ffffffff8074f4a6_default;
        }
        if (param_2 != 0x80044103) {
          if (param_2 == 0x8004410c) {
            uVar4 = FUN_ffffffff8074ffa0(local_30,*param_3);
          }
          goto switchD_ffffffff8074f4a6_default;
        }
        local_30[0x2d] = *param_3;
      }
      goto LAB_ffffffff8074f857;
    }
    if (param_2 < 0x8004667e) {
      if (param_2 == 0x8004410f) {
        uVar3 = *param_3;
        uVar4 = 0x16;
        if (1 < uVar3 - 1) goto switchD_ffffffff8074f4a6_default;
        mtx_lock_flags(local_30 + 0x1e,0,0,0);
        local_30[0x36] = uVar3;
      }
      else {
        if (param_2 == 0x8004667c) {
          uVar4 = FUN_ffffffff809399e0(*param_3,local_30 + 0x16);
          goto switchD_ffffffff8074f4a6_default;
        }
        if (param_2 != 0x8004667d) goto switchD_ffffffff8074f4a6_default;
        mtx_lock_flags(local_30 + 0x1e,0,0,0);
        uVar3 = (uint)(*param_3 != 0) | *local_30 & 0xfffffffe;
LAB_ffffffff8074f7a6:
        *local_30 = uVar3;
      }
    }
    else if (param_2 < 0x80084109) {
      if (param_2 == 0x8004667e) {
        mtx_lock_flags(local_30 + 0x1e,0,0,0);
        uVar3 = (*local_30 & 0xfffffffd) + (uint)(*param_3 != 0) * 2;
        goto LAB_ffffffff8074f7a6;
      }
      if (param_2 != 0x80084107) goto switchD_ffffffff8074f4a6_default;
      mtx_lock_flags(local_30 + 0x1e,0,0,0);
      *(undefined8 *)(local_30 + 0x37) = *(undefined8 *)param_3;
    }
    else {
      if (param_2 != 0x80084109) {
        if (param_2 != 0x800c410b) goto switchD_ffffffff8074f4a6_default;
        FUN_ffffffff8074feb0(local_30,*param_3,*(undefined8 *)(param_3 + 1));
        goto LAB_ffffffff8074f857;
      }
      mtx_lock_flags(local_30 + 0x1e,0,0,0);
      *(undefined8 *)(local_30 + 0x39) = *(undefined8 *)param_3;
    }
LAB_ffffffff8074f848:
    mtx_unlock_flags(local_30 + 0x1e,0,0,0);
  }
LAB_ffffffff8074f857:
  uVar4 = 0;
switchD_ffffffff8074f4a6_default:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar4;
}

