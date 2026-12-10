// ioctl__hdmi @ ffffffff80d82250  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

int ioctl__hdmi(undefined8 param_1,long param_2,uint *param_3)

{
  uint uVar1;
  code *pcVar2;
  char cVar3;
  int iVar4;
  undefined4 uVar5;
  undefined *puVar6;
  undefined *puVar7;
  ulong *in_GS_OFFSET;
  undefined8 local_70;
  undefined8 local_68;
  undefined6 uStack_60;
  undefined2 local_5a;
  undefined6 uStack_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  undefined4 local_38;
  long local_30;
  
  local_30 = __stack_chk_guard;
  iVar4 = -0x7fc8fff1;
  if (DAT_ffffffff83f65488 != 1) goto LAB_ffffffff80d828a0;
  if (param_2 == 0xc0088d0b) {
    mtx_lock_flags(&DAT_ffffffff83f62ac0,0,0,0);
    while (DAT_ffffffff83f65490 != 0) {
      ipmi_sleep_e322f0(&DAT_ffffffff83f62aa8,&DAT_ffffffff83f62aa8,0,"hdmi_data",0,0,0x100);
    }
    DAT_ffffffff83f65490 = 1;
    mtx_unlock_flags(&DAT_ffffffff83f62ac0,0,0,0);
    iVar4 = FUN_ffffffff808e13e0(*(undefined8 *)param_3);
    mtx_lock_flags(&DAT_ffffffff83f62ac0,0,0,0);
    DAT_ffffffff83f65490 = DAT_ffffffff83f65490 + -1;
    wakeup_one(&DAT_ffffffff83f62aa8);
    mtx_unlock_flags(&DAT_ffffffff83f62ac0,0,0,0);
    if (__stack_chk_guard == local_30) {
      return iVar4;
    }
    goto LAB_ffffffff80d828c5;
  }
  sx_xlock(&DAT_ffffffff83f62a68,0,0,0);
  iVar4 = 0x16;
  if (param_2 < 0xc0068d09) {
    if (param_2 < 0xc0028d33) {
      switch(param_2) {
      case 0x20008d01:
        DAT_ffffffff83f6548c = 1;
        FUN_ffffffff80dda150();
        iVar4 = FUN_ffffffff806bfa70();
        break;
      case 0x20008d02:
      case 0x20008d03:
      case 0x20008d04:
      case 0x20008d05:
      case 0x20008d06:
      case 0x20008d07:
      case 0x20008d08:
      case 0x20008d09:
      case 0x20008d0a:
      case 0x20008d0b:
      case 0x20008d0c:
      case 0x20008d0d:
      case 0x20008d0e:
      case 0x20008d0f:
      case 0x20008d10:
      case 0x20008d11:
      case 0x20008d12:
      case 0x20008d13:
      case 0x20008d14:
      case 0x20008d15:
      case 0x20008d16:
      case 0x20008d18:
      case 0x20008d19:
      case 0x20008d1a:
      case 0x20008d1b:
      case 0x20008d1c:
      case 0x20008d1d:
      case 0x20008d1e:
      case 0x20008d20:
      case 0x20008d21:
        break;
      case 0x20008d17:
        iVar4 = ref_transmitCecSignalForFlava3();
        break;
      case 0x20008d1f:
        iVar4 = FUN_ffffffff805ec230();
        break;
      case 0x20008d22:
        iVar4 = FUN_ffffffff805ec420(0);
        break;
      default:
        if (param_2 == 0xc0028d29) {
          iVar4 = -0x7fc8ffff;
          if ((ushort)*param_3 < 2) {
            iVar4 = ref_setAllmVerde((ushort)*param_3);
          }
        }
        else if (param_2 == 0xc0028d32) {
          iVar4 = -0x7fc8ffff;
          if ((ushort)*param_3 < 5) {
            iVar4 = FUN_ffffffff806c0de0((ushort)*param_3);
          }
        }
      }
    }
    else {
      switch(param_2) {
      case 0xc0048d05:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          iVar4 = ref_sceHdmiSetAudioMute(*param_3,0);
        }
        break;
      case 0xc0048d06:
      case 0xc0048d07:
      case 0xc0048d09:
      case 0xc0048d0b:
      case 0xc0048d0c:
      case 0xc0048d0d:
      case 0xc0048d0e:
      case 0xc0048d0f:
      case 0xc0048d10:
      case 0xc0048d12:
      case 0xc0048d15:
      case 0xc0048d17:
      case 0xc0048d1a:
      case 0xc0048d1b:
      case 0xc0048d1d:
      case 0xc0048d1f:
      case 0xc0048d22:
      case 0xc0048d23:
      case 0xc0048d24:
      case 0xc0048d25:
      case 0xc0048d26:
      case 0xc0048d27:
        break;
      case 0xc0048d08:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          iVar4 = FUN_ffffffff804c3f70();
        }
        break;
      case 0xc0048d0a:
        iVar4 = FUN_ffffffff80dda050(param_3);
        break;
      case 0xc0048d11:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          iVar4 = FUN_ffffffff80810630();
        }
        break;
      case 0xc0048d13:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          iVar4 = FUN_ffffffff80d44a60();
        }
        break;
      case 0xc0048d14:
        uVar1 = *param_3;
        iVar4 = -0x7fc8ffff;
        if (uVar1 < 2) {
          uVar5 = FUN_ffffffff80d445d0();
          iVar4 = FUN_ffffffff80d44290(uVar1,uVar5,1);
        }
        break;
      case 0xc0048d16:
        iVar4 = FUN_ffffffff806bfa40(*param_3);
        break;
      case 0xc0048d18:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          iVar4 = FUN_ffffffff80a96260();
        }
        break;
      case 0xc0048d19:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          if (DAT_ffffffff83f6548c != 3) goto LAB_ffffffff80d828c1;
          iVar4 = ref_sceHdmiControlEncryption();
        }
        break;
      case 0xc0048d1c:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          iVar4 = FUN_ffffffff806c0d60();
        }
        break;
      case 0xc0048d1e:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          FUN_ffffffff80cb3b40();
          iVar4 = ref_sceControlCec(*param_3,0);
        }
        break;
      case 0xc0048d20:
        iVar4 = FUN_ffffffff8089b3c0(*param_3);
        break;
      case 0xc0048d21:
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 2) {
          iVar4 = FUN_ffffffff805ec380(*param_3,0);
        }
        break;
      case 0xc0048d28:
        puVar6 = &DAT_ffffffff814a56e6;
        if (*param_3 == 2) {
          puVar6 = &DAT_ffffffff8150c9bc;
        }
        puVar7 = &DAT_ffffffff814dbfbf;
        if (*param_3 != 0) {
          puVar7 = puVar6;
        }
        printf("[HDMI] == FRL Control  [%s]\n",puVar7);
        iVar4 = -0x7fc8ffff;
        if (*param_3 < 3) {
          iVar4 = FUN_ffffffff806c0d90();
        }
        break;
      default:
        if (param_2 == 0xc0028d33) {
          iVar4 = FUN_ffffffff806c1900((ushort)*param_3);
        }
      }
    }
    goto switchD_ffffffff80d823ac_caseD_c0048d06;
  }
  if (0xc0188d0f < param_2) {
    if (param_2 < 0xc01c8d03) {
      if (param_2 == 0xc0188d10) {
        iVar4 = FUN_ffffffff804c3fa0(param_3);
      }
      else if (param_2 == 0xc0188d12) {
        iVar4 = FUN_ffffffff80d44290((char)*param_3,*(char *)((long)param_3 + 1) == '\x01',0);
      }
    }
    else if (param_2 == 0xc01c8d03) {
      cVar3 = FUN_ffffffff80dda220();
      if (cVar3 == '\0') {
LAB_ffffffff80d828c1:
        iVar4 = 0;
      }
      else {
        iVar4 = FUN_ffffffff80a94cd0(param_3);
      }
    }
    else if (param_2 == 0xc01c8d06) {
      iVar4 = ref_setAudioCopyControlForFlava3(param_3);
    }
    else if (param_2 == 0xc01e8d02) {
      cVar3 = FUN_ffffffff80dda220();
      if (((cVar3 == '\0') && (iVar4 = FUN_ffffffff806c0d80(), iVar4 != 1)) &&
         (iVar4 = FUN_ffffffff806c0d70(), iVar4 != 1)) goto LAB_ffffffff80d828c1;
      iVar4 = FUN_ffffffff806c0330(param_3);
    }
    goto switchD_ffffffff80d823ac_caseD_c0048d06;
  }
  if (param_2 < 0xc0088d0f) {
    if (param_2 == 0xc0068d09) {
      iVar4 = ref_setHdmiDeviceSetColorSpaceDirectForFlava3(param_3);
    }
    else if (param_2 == 0xc0088d0c) {
      iVar4 = FUN_ffffffff80dda1c0(*(undefined8 *)param_3);
    }
    else if (param_2 == 0xc0088d0d) {
      iVar4 = FUN_ffffffff80b79850(*(undefined8 *)param_3);
    }
    goto switchD_ffffffff80d823ac_caseD_c0048d06;
  }
  switch(param_2) {
  case 0xc0108d07:
    FUN_ffffffff80d828d0();
    iVar4 = FUN_ffffffff80810570(*(undefined8 *)param_3);
    goto LAB_ffffffff80d82863;
  case 0xc0108d08:
  case 0xc0108d09:
  case 0xc0108d0a:
  case 0xc0108d0b:
  case 0xc0108d0c:
  case 0xc0108d0d:
  case 0xc0108d0f:
  case 0xc0108d10:
  case 0xc0108d11:
  case 0xc0108d12:
  case 0xc0108d13:
  case 0xc0108d14:
  case 0xc0108d16:
  case 0xc0108d17:
  case 0xc0108d18:
  case 0xc0108d19:
  case 0xc0108d1c:
  case 0xc0108d1e:
  case 0xc0108d1f:
  case 0xc0108d20:
  case 0xc0108d21:
  case 0xc0108d22:
  case 0xc0108d23:
  case 0xc0108d24:
  case 0xc0108d25:
  case 0xc0108d26:
  case 0xc0108d27:
  case 0xc0108d28:
  case 0xc0108d29:
    break;
  case 0xc0108d0e:
    FUN_ffffffff80d828d0();
    iVar4 = FUN_ffffffff804c3eb0(param_3);
    goto LAB_ffffffff80d82863;
  case 0xc0108d15:
    iVar4 = ref_getAksv(param_3);
    break;
  case 0xc0108d1a:
    iVar4 = FUN_ffffffff80b79c50(param_3);
    break;
  case 0xc0108d1b:
    FUN_ffffffff80d828d0();
    iVar4 = FUN_ffffffff804949e0(param_3);
    goto LAB_ffffffff80d82863;
  case 0xc0108d1d:
    FUN_ffffffff80d828d0();
    iVar4 = FUN_ffffffff808105d0(*(undefined8 *)param_3);
LAB_ffffffff80d82863:
    FUN_ffffffff80d82960();
    break;
  case 0xc0108d2a:
    uStack_58 = 0;
    uStack_60 = 0;
    local_5a = 0;
    local_68 = 0;
    local_70 = 0;
    iVar4 = FUN_ffffffff80d829b0(*(undefined8 *)param_3,&local_70,0x1e);
    if (iVar4 == 0) {
      local_38 = 0;
      local_40 = 0;
      local_48 = 0;
      local_50 = 0;
      iVar4 = FUN_ffffffff80d829b0(*(undefined8 *)(param_3 + 2),&local_50,0x1c);
      if (iVar4 == 0) {
        iVar4 = ref_linkConfigVerde(&local_70,&local_50);
      }
    }
    break;
  default:
    if (param_2 == 0xc0088d0f) {
      FUN_ffffffff80d828d0();
      iVar4 = FUN_ffffffff804c3f10(param_3);
      goto LAB_ffffffff80d82863;
    }
  }
switchD_ffffffff80d823ac_caseD_c0048d06:
  if ((DAT_ffffffff83f62a80 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    sx_xunlock();
  }
  else {
    sx_sunlock(&DAT_ffffffff83f62a68,0,0);
  }
LAB_ffffffff80d828a0:
  if (__stack_chk_guard == local_30) {
    return iVar4;
  }
LAB_ffffffff80d828c5:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}

