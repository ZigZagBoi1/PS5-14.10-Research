// ioctl__usbc @ ffffffff80cfed80  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: cdevsw */

ulong ioctl__usbc(undefined8 param_1,long param_2,byte *param_3)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  ulong uVar4;
  uint uVar5;
  undefined *puVar6;
  ulong uVar7;
  char *pcVar8;
  byte bVar9;
  
  if (param_2 == 0x4001b901) {
LAB_ffffffff80cff037:
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    while (DAT_ffffffff83f030f0 != 0) {
      ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
    }
    DAT_ffffffff83f030f0 = 1;
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
    bzero(&DAT_ffffffff83f02110,0x7f0);
    DAT_ffffffff83f02111 = 0x12;
    DAT_ffffffff83f02112 = 0;
    _DAT_ffffffff83f02116 = 0x200000;
    uVar3 = ref__mdelay();
    if ((uVar3 == 0) && (uVar3 = 0x81a40008, (byte)((byte)DAT_ffffffff83f0290e - 1) < 3)) {
      uVar3 = (uint)(byte)DAT_ffffffff83f0290e;
      *param_3 = (byte)DAT_ffffffff83f0290e;
      pcVar8 = "[USBC] GET_SERVICE_STATE [OK] State(%u)\n";
      uVar4 = 0;
      goto LAB_ffffffff80cff107;
    }
    pcVar8 = "[USBC][ERR] GET_SERVICE_STATE [NG][0x%X]\n";
LAB_ffffffff80cff102:
    uVar4 = (ulong)uVar3;
    goto LAB_ffffffff80cff107;
  }
  if ((param_2 == 0x8001b929) || (param_2 == 0x4008b928)) {
    uVar4 = FUN_ffffffff80cfceb0();
    uVar3 = (uint)uVar4;
  }
  else {
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    while (DAT_ffffffff83f030f0 != 0) {
      ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
    }
    DAT_ffffffff83f030f0 = 1;
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
    uVar3 = 0x81a40103;
    if ((((DAT_ffffffff83f020b8 == '\x01') && (uVar3 = 0x81a40101, DAT_ffffffff83f02108 == '\x01'))
        && (uVar3 = 0x81a40102, DAT_ffffffff83f0210c == '\x01')) &&
       (uVar3 = 0x81a40001, 0xfd < (byte)(DAT_ffffffff83f02100 - 4U))) {
      uVar3 = 0x81a4000d;
      if ((DAT_ffffffff83f02104 & 1) != 0) {
        uVar3 = 0;
      }
      if (DAT_ffffffff83f0210d < 2 && (DAT_ffffffff83f0210e < 6 || DAT_ffffffff83f0210d != 1)) {
        uVar3 = 0;
      }
    }
    uVar4 = (ulong)uVar3;
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    DAT_ffffffff83f030f0 = DAT_ffffffff83f030f0 + -1;
    wakeup_one(&DAT_ffffffff83f020e0);
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
  }
  if (uVar3 != 0) {
    return uVar4;
  }
  if (param_2 < 0x8004b90e) {
    if (param_2 < 0x8001b91e) {
      if (param_2 == 0x4001b901) goto LAB_ffffffff80cff037;
      if (param_2 != 0x4008b928) {
        if (param_2 == 0x4014b902) {
          mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
          while (DAT_ffffffff83f030f0 != 0) {
            ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
          }
          DAT_ffffffff83f030f0 = 1;
          mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
          uVar3 = FUN_ffffffff80cfff20(param_3);
          mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
          DAT_ffffffff83f030f0 = DAT_ffffffff83f030f0 + -1;
          wakeup_one(&DAT_ffffffff83f020e0);
          mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
          return (ulong)uVar3;
        }
        goto switchD_ffffffff80cfef33_caseD_8004b90f;
      }
      mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
      while (DAT_ffffffff83f030f0 != 0) {
        ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
      }
      DAT_ffffffff83f030f0 = 1;
      mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
      bzero(&DAT_ffffffff83f02110,0x7f0);
      DAT_ffffffff83f02111 = 0x12;
      DAT_ffffffff83f02112 = 0x30;
      _DAT_ffffffff83f02116 = 0x200000;
      uVar3 = ref__mdelay();
      if (uVar3 == 0) {
        uVar3 = 0x81a40008;
        if ((byte)DAT_ffffffff83f0290e == 0) {
          uVar7 = 1;
        }
        else {
          if ((byte)DAT_ffffffff83f0290e != 1) goto LAB_ffffffff80cff74a;
          uVar7 = 2;
        }
        *param_3 = (byte)uVar7;
        bVar9 = DAT_ffffffff83f0290e._1_1_;
        if (DAT_ffffffff83f0290e._1_1_ < 3) {
          param_3[1] = DAT_ffffffff83f0290e._1_1_;
          pcVar8 = "[USBC] GET_CCC_DEV_CONN_STATE [OK] ConnState(%u) Orient(%u)\n";
          uVar4 = 0;
          goto LAB_ffffffff80cffa7e;
        }
      }
LAB_ffffffff80cff74a:
      pcVar8 = "[USBC][ERR] GET_CCC_DEV_CONN_STATE [NG][0x%X]\n";
      goto LAB_ffffffff80cff102;
    }
    if (param_2 == 0x8001b91e) {
      bVar9 = *param_3;
      mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
      while (DAT_ffffffff83f030f0 != 0) {
        ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
      }
      DAT_ffffffff83f030f0 = 1;
      mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
      DAT_ffffffff83f03100 = bVar9 == 1;
      pcVar8 = "[USBC][ERR] unknown boot mode (%u)\n";
      if ((bool)DAT_ffffffff83f03100) {
        pcVar8 = "[USBC] boot mode (%u)\n";
      }
      uVar3 = 0x16;
      if ((bool)DAT_ffffffff83f03100) {
        uVar3 = 0;
      }
      mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
      DAT_ffffffff83f030f0 = DAT_ffffffff83f030f0 + -1;
      wakeup_one(&DAT_ffffffff83f020e0);
      mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
      printf(pcVar8,bVar9);
      return (ulong)uVar3;
    }
    if (param_2 == 0x8001b929) {
      bVar9 = *param_3;
      mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
      while (DAT_ffffffff83f030f0 != 0) {
        ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
      }
      DAT_ffffffff83f030f0 = 1;
      mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
      bzero(&DAT_ffffffff83f02110,0x7f0);
      DAT_ffffffff83f02111 = 0x12;
      DAT_ffffffff83f02112 = 0x31;
      _DAT_ffffffff83f02116 = _DAT_ffffffff83f02116 & 0xffff0000;
      if ((byte)(bVar9 - 1) < 3) {
        _DAT_ffffffff83f02116 = 0x200000;
        DAT_ffffffff83f0211c = bVar9;
        uVar3 = ref__mdelay();
        if (uVar3 == 0) {
          uVar3 = (uint)bVar9;
          pcVar8 = "[USBC] SET_CCC_RP [OK] Rp(%u)\n";
          uVar4 = 0;
          goto LAB_ffffffff80cff107;
        }
        uVar7 = (ulong)uVar3;
      }
      else {
        uVar7 = 0x81a40003;
        bVar9 = 0;
      }
      pcVar8 = "[USBC][ERR] SET_CCC_RP [NG][0x%X] Rp(%u)\n";
      uVar4 = uVar7;
LAB_ffffffff80cffa7e:
      printf(pcVar8,uVar7,bVar9);
    }
    else {
      if (param_2 != 0x8001b980) goto switchD_ffffffff80cfef33_caseD_8004b90f;
      bVar9 = *param_3;
      mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
      while (DAT_ffffffff83f030f0 != 0) {
        ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
      }
      DAT_ffffffff83f030f0 = 1;
      mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
      bzero(&DAT_ffffffff83f02110,0x7f0);
      bVar1 = 1;
      DAT_ffffffff83f02111 = 5;
      DAT_ffffffff83f02112 = 0;
      _DAT_ffffffff83f02116 = _DAT_ffffffff83f02116 & 0xffff0000;
      DAT_ffffffff83f0211c = 2;
      if (bVar9 == 1) {
LAB_ffffffff80cff288:
        _DAT_ffffffff83f02116 = 0x200000;
        DAT_ffffffff83f0211d = bVar1;
        uVar3 = ref__mdelay();
        if (uVar3 == 0) {
          puVar6 = &DAT_ffffffff81570014;
          if (bVar9 == 1) {
            puVar6 = &DAT_ffffffff81542242;
          }
          uVar4 = 0;
          printf("[USBC] DevPM USB %s [OK]\n",puVar6);
          goto LAB_ffffffff80cff10e;
        }
      }
      else {
        uVar3 = 0x81a40003;
        if (bVar9 == 2) {
          bVar1 = 0;
          goto LAB_ffffffff80cff288;
        }
      }
      puVar6 = &DAT_ffffffff81570014;
      uVar4 = (ulong)uVar3;
      if (bVar9 == 1) {
        puVar6 = &DAT_ffffffff81542242;
      }
      printf("[USBC][ERR] DevPM USB %s [NG][0x%X]\n",puVar6,uVar3);
    }
    goto LAB_ffffffff80cff10e;
  }
  if (0xc004b90e < param_2) {
    if (param_2 < 0xc008b91a) {
      if (param_2 == 0xc004b90f) {
        bVar9 = *param_3;
        mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
        while (DAT_ffffffff83f030f0 != 0) {
          ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
        }
        DAT_ffffffff83f030f0 = 1;
        mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
        bzero(&DAT_ffffffff83f02110,0x7f0);
        DAT_ffffffff83f02111 = 0x12;
        DAT_ffffffff83f02112 = 0x11;
        _DAT_ffffffff83f02116 = 0x200000;
        DAT_ffffffff83f0211c = bVar9;
        uVar3 = ref__mdelay();
        uVar5 = (uint)bVar9;
        if ((uVar3 == 0) && (uVar3 = 0x81a40008, (byte)((byte)DAT_ffffffff83f0290e - 1) < 8)) {
          uVar2 = (uint)(byte)DAT_ffffffff83f0290e;
          param_3[1] = (byte)DAT_ffffffff83f0290e;
          pcVar8 = "[USBC] GET_PDCON_OP_MODE [OK] PortId(%02X) OpMode(%u)\n";
          uVar4 = 0;
          uVar3 = uVar5;
          uVar5 = uVar2;
        }
        else {
          pcVar8 = "[USBC][ERR] GET_PDCON_OP_MODE [NG][0x%X] portid(%02X)\n";
          uVar4 = (ulong)uVar3;
        }
LAB_ffffffff80cffa24:
        printf(pcVar8,uVar3,uVar5);
        goto LAB_ffffffff80cffa2b;
      }
      if (param_2 == 0xc004b919) {
        uVar4 = FUN_ffffffff80cfc300(*param_3,param_3 + 1);
        return uVar4;
      }
    }
    else {
      if (param_2 == 0xc008b91a) {
        uVar4 = FUN_ffffffff80cfc450(*param_3,param_3 + 4);
        return uVar4;
      }
      if (param_2 == 0xc00cb90d) {
        uVar4 = FUN_ffffffff80cfb940
                          (*param_3,param_3 + 1,param_3 + 2,param_3 + 3,param_3 + 4,param_3 + 5,
                           param_3 + 6,param_3 + 7,param_3 + 8,param_3 + 9);
        return uVar4;
      }
    }
    goto switchD_ffffffff80cfef33_caseD_8004b90f;
  }
  switch(param_2) {
  case 0x8004b90e:
    uVar4 = FUN_ffffffff80cffbc0(*param_3,param_3[1]);
    return uVar4;
  case 0x8004b910:
    bVar9 = *param_3;
    bVar1 = param_3[1];
    uVar5 = 0;
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    while (DAT_ffffffff83f030f0 != 0) {
      ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
    }
    uVar3 = (uint)bVar9;
    DAT_ffffffff83f030f0 = 1;
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
    bzero(&DAT_ffffffff83f02110,0x7f0);
    uVar4 = 0x81a40003;
    DAT_ffffffff83f02111 = 0x12;
    DAT_ffffffff83f02112 = 0x12;
    _DAT_ffffffff83f02116 = _DAT_ffffffff83f02116 & 0xffff0000;
    if ((byte)(bVar1 - 1) < 2) {
      uVar5 = (uint)bVar1;
      _DAT_ffffffff83f02116 = 0x200000;
      DAT_ffffffff83f0211c = bVar9;
      DAT_ffffffff83f0211d = bVar1;
      uVar2 = ref__mdelay();
      if (uVar2 == 0) {
        pcVar8 = "[USBC] SET_OPT_PDP_ENABLE [OK] PortId(%02X) Enable(%u)\n";
        uVar4 = 0;
        goto LAB_ffffffff80cffa24;
      }
      uVar4 = (ulong)uVar2;
    }
    printf("[USBC][ERR] SET_OPT_PDP_ENABLE [NG][0x%X] PortId(%02X) Enable(%u)\n",uVar4,uVar3,uVar5);
LAB_ffffffff80cffa2b:
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    DAT_ffffffff83f030f0 = DAT_ffffffff83f030f0 + -1;
    wakeup_one(&DAT_ffffffff83f020e0);
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
    return uVar4;
  case 0x8004b913:
    bVar9 = *param_3;
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    while (DAT_ffffffff83f030f0 != 0) {
      ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
    }
    DAT_ffffffff83f030f0 = 1;
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
    bzero(&DAT_ffffffff83f02110,0x7f0);
    DAT_ffffffff83f02111 = 0x12;
    DAT_ffffffff83f02112 = 0x15;
    _DAT_ffffffff83f02116 = 0x200000;
    DAT_ffffffff83f0211c = bVar9;
    uVar3 = ref__mdelay();
    if (uVar3 != 0) {
      pcVar8 = "[USBC][ERR] NOTIFY_SOC_WORKING [NG][0x%X] PortId(%02X)\n";
LAB_ffffffff80cff67b:
      uVar4 = (ulong)uVar3;
      uVar7 = (ulong)uVar3;
      goto LAB_ffffffff80cffa7e;
    }
    uVar4 = 0;
    pcVar8 = "[USBC] NOTIFY_SOC_WORKING [OK] PortId(%02X)\n";
    uVar3 = (uint)bVar9;
    goto LAB_ffffffff80cff107;
  case 0x8004b914:
    bVar9 = *param_3;
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    while (DAT_ffffffff83f030f0 != 0) {
      ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
    }
    DAT_ffffffff83f030f0 = 1;
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
    bzero(&DAT_ffffffff83f02110,0x7f0);
    DAT_ffffffff83f02111 = 0x12;
    DAT_ffffffff83f02112 = 0x16;
    _DAT_ffffffff83f02116 = 0x200000;
    DAT_ffffffff83f0211c = bVar9;
    uVar3 = ref__mdelay();
    if (uVar3 != 0) {
      pcVar8 = "[USBC][ERR] NOTIFY_SOC_DOWNLOAD_STANDBY [NG][0x%X] PortId(%02X)\n";
      goto LAB_ffffffff80cff67b;
    }
    uVar4 = 0;
    pcVar8 = "[USBC] NOTIFY_SOC_DOWNLOAD_STANDBY [OK] PortId(%02X)\n";
    uVar3 = (uint)bVar9;
LAB_ffffffff80cff107:
    printf(pcVar8,uVar3);
LAB_ffffffff80cff10e:
    mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
    DAT_ffffffff83f030f0 = DAT_ffffffff83f030f0 + -1;
    wakeup_one(&DAT_ffffffff83f020e0);
    mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
    break;
  default:
    if (param_2 == 0x8064b917) {
      mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
      while (DAT_ffffffff83f030f0 != 0) {
        ipmi_sleep_e322f0(&DAT_ffffffff83f020e0,&DAT_ffffffff83f020e0,0,"usbc_ctrl",0,0,0x100);
      }
      DAT_ffffffff83f030f0 = 1;
      mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
      bVar1 = DAT_ffffffff83f0210e;
      bVar9 = DAT_ffffffff83f0210d;
      if (DAT_ffffffff83f0210d < 2) {
        mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
        DAT_ffffffff83f030f0 = DAT_ffffffff83f030f0 + -1;
        wakeup_one(&DAT_ffffffff83f020e0);
        mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
        if (bVar9 != 1) {
          return 0x81a40102;
        }
        if (bVar1 < 3) {
          return 0x81a40102;
        }
      }
      else {
        mtx_lock_flags(&DAT_ffffffff83f020f8,0,0,0);
        DAT_ffffffff83f030f0 = DAT_ffffffff83f030f0 + -1;
        wakeup_one(&DAT_ffffffff83f020e0);
        mtx_unlock_flags(&DAT_ffffffff83f020f8,0,0,0);
      }
      uVar4 = FUN_ffffffff80cffd20(*param_3,param_3[1],param_3 + 4);
      return uVar4;
    }
  case 0x8004b90f:
  case 0x8004b911:
  case 0x8004b912:
switchD_ffffffff80cfef33_caseD_8004b90f:
    printf("[USBC][ERR] Unknown Command(%08lX)\n",param_2);
    uVar4 = 0x81a40104;
  }
  return uVar4;
}

