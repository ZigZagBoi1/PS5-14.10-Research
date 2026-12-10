// ioctl__diag @ ffffffff80bd8480  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__diag(undefined8 param_1,long param_2,int *param_3)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  uint uVar4;
  undefined4 *puVar5;
  undefined *puVar6;
  uint uVar7;
  long lVar8;
  bool bVar9;
  
  uVar3 = 0x2d;
  if (param_2 < 0xc0105401) {
    if (param_2 < 0xc0085402) {
      if (0x80085417 < param_2) {
        if ((param_2 - 0xc0045403U < 5) && ((0x15UL >> (param_2 - 0xc0045403U & 0x3f) & 1) != 0)) {
          return 0x2d;
        }
        if (param_2 != 0x80085418) {
          return 0x16;
        }
        iVar1 = *param_3;
        iVar2 = param_3[1];
LAB_ffffffff80bd8624:
        uVar3 = diag_bapm_universal_start(iVar1,iVar2);
        return uVar3;
      }
      if (param_2 == 0x20005417) {
        uVar3 = FUN_ffffffff80879610();
        return uVar3;
      }
      if (param_2 != 0x40045419) {
        if (param_2 != 0x80045416) {
          return 0x16;
        }
        iVar1 = *param_3;
        iVar2 = 0;
        goto LAB_ffffffff80bd8624;
      }
      iVar2 = FUN_ffffffff8092e2e0();
      *param_3 = iVar2;
    }
    else {
      if (param_2 < 0xc0085415) {
        if (param_2 == 0xc0085402) {
          return 0x2d;
        }
        if (param_2 == 0xc0085408) {
          return 0x2d;
        }
        return 0x16;
      }
      if (param_2 == 0xc0085415) {
        uVar3 = FUN_ffffffff80acf710(param_3 + 1);
        return uVar3;
      }
      if (param_2 == 0xc00c541a) {
        uVar4 = param_3[1];
        if (0x17 < (uVar4 >> 2 | uVar4 << 0x1e)) {
          return 0x16;
        }
        if ((0xf001ffU >> (uVar4 >> 2 & 0x1f) & 1) == 0) {
          return 0x16;
        }
        uVar4 = uVar4 | 0x5a000;
      }
      else {
        if (param_2 != 0xc00c541b) {
          return 0x16;
        }
        uVar4 = param_3[1];
        lVar8 = 0;
        while (uVar4 != *(uint *)((long)&DAT_ffffffff81b06d50 + lVar8)) {
          lVar8 = lVar8 + 4;
          if (lVar8 == 0x7c) {
            return 0x16;
          }
        }
      }
      if (*param_3 == 0) {
        iVar2 = FUN_ffffffff80ead9c0(uVar4);
        param_3[2] = iVar2;
      }
      else {
        FUN_ffffffff80eadb10(uVar4,param_3[2]);
      }
    }
    goto LAB_ffffffff80bd8871;
  }
  if (0xc01a5409 < param_2) {
    if (param_2 < 0xc020540c) {
      if (param_2 - 0xc01c540eU < 3) {
        return 0x13;
      }
      if (param_2 == 0xc01a540a) {
        return 0x2d;
      }
    }
    else {
      if (param_2 - 0xc020540cU < 2) {
        return 0x13;
      }
      if (param_2 == 0xc028540b) {
        return 0x2d;
      }
    }
switchD_ffffffff80bd8556_caseD_c0105404:
    return 0x16;
  }
  switch(param_2) {
  case 0xc0105401:
    switch(param_3[1]) {
    case 0:
      if (*param_3 == 0) {
        iVar2 = 0x2303;
LAB_ffffffff80bd8863:
        uVar4 = FUN_ffffffff80bf3570(iVar2);
        *(ulong *)(param_3 + 2) = (ulong)uVar4;
      }
      else {
        FUN_ffffffff80bf43d0(0x2303,param_3[2]);
      }
      goto LAB_ffffffff80bd8871;
    case 1:
    case 2:
    case 3:
    case 4:
    case 5:
      if (*param_3 == 0) {
        iVar2 = 0x31c0;
        goto LAB_ffffffff80bd8863;
      }
      FUN_ffffffff80bf43d0(0x31c0,param_3[2]);
      goto LAB_ffffffff80bd8871;
    case 6:
    case 7:
    case 8:
    case 9:
    case 10:
    case 0xb:
    case 0xc:
    case 0xd:
    case 0xe:
    case 0xf:
    case 0x10:
    case 0x11:
    case 0x12:
    case 0x13:
    case 0x14:
    case 0x15:
    case 0x16:
    case 0x17:
    case 0x18:
    case 0x19:
    case 0x1a:
    case 0x1b:
    case 0x1c:
    case 0x1d:
    case 0x1e:
    case 0x1f:
    case 0x20:
    case 0x21:
    case 0x22:
    case 0x23:
    case 0x24:
    case 0x25:
    case 0x26:
    case 0x27:
    case 0x28:
    case 0x29:
    case 0x2a:
    case 0x2b:
    case 0x2c:
    case 0x2d:
    case 0x2e:
    case 0x2f:
    case 0x30:
    case 0x36:
    case 0x37:
    case 0x38:
    case 0x39:
    case 0x3a:
    case 0x3b:
    case 0x3c:
    case 0x3d:
    case 0x3e:
    case 0x3f:
    case 0x40:
      goto switchD_ffffffff80bd8556_caseD_c0105404;
    case 0x31:
      if (*param_3 == 0) {
        uVar3 = 0xc400;
LAB_ffffffff80bd8901:
        uVar4 = FUN_ffffffff80bf46b0(0,uVar3);
        *(ulong *)(param_3 + 2) = (ulong)uVar4;
        return 0;
      }
      iVar2 = param_3[2];
      uVar3 = 0xc400;
      break;
    case 0x32:
      if (*param_3 == 0) {
        uVar3 = 0xc401;
        goto LAB_ffffffff80bd8901;
      }
      iVar2 = param_3[2];
      uVar3 = 0xc401;
      break;
    case 0x33:
      if (*param_3 == 0) {
        uVar3 = 0xc405;
        goto LAB_ffffffff80bd8901;
      }
      iVar2 = param_3[2];
      uVar3 = 0xc405;
      break;
    case 0x34:
      if (*param_3 == 0) {
        uVar3 = 0xc406;
        goto LAB_ffffffff80bd8901;
      }
      iVar2 = param_3[2];
      uVar3 = 0xc406;
      break;
    case 0x35:
      if (*param_3 == 0) {
        uVar3 = 0xc409;
        goto LAB_ffffffff80bd8901;
      }
      iVar2 = param_3[2];
      uVar3 = 0xc409;
      break;
    default:
      goto switchD_ffffffff80bd8556_caseD_c0105404;
    }
    FUN_ffffffff80bf4720(0,uVar3,iVar2);
LAB_ffffffff80bd8871:
    uVar3 = 0;
    break;
  case 0xc0105402:
  case 0xc0105403:
  case 0xc0105405:
  case 0xc0105406:
  case 0xc0105407:
  case 0xc0105408:
  case 0xc0105409:
  case 0xc010540a:
  case 0xc010540b:
  case 0xc010540c:
  case 0xc010540d:
  case 0xc010540e:
  case 0xc010540f:
  case 0xc0105410:
  case 0xc0105411:
    goto switchD_ffffffff80bd8556_caseD_c0105404;
  case 0xc0105404:
    break;
  case 0xc0105412:
    iVar2 = param_3[1];
    lVar8 = 0;
    uVar3 = 0x16;
    do {
      if (iVar2 == *(int *)((long)&DAT_ffffffff81b062e0 + lVar8)) goto LAB_ffffffff80bd8717;
      lVar8 = lVar8 + 4;
    } while (lVar8 != 0x840);
    break;
  case 0xc0105413:
    iVar2 = param_3[1];
    lVar8 = 0;
    uVar3 = 0x16;
    do {
      if (iVar2 == *(int *)((long)&DAT_ffffffff81b06b20 + lVar8)) goto LAB_ffffffff80bd8717;
      lVar8 = lVar8 + 4;
    } while (lVar8 != 200);
    break;
  default:
    if (param_2 == 0xc0145414) {
      if (0xf < (ulong)(uint)param_3[1]) {
        return 0x16;
      }
      bVar9 = (char)param_3[4] != '\0';
      uVar4 = 0xd;
      puVar5 = &DAT_ffffffff81b06bf0;
      if (bVar9) {
        uVar4 = 0x28;
        puVar5 = &DAT_ffffffff81b06c70;
      }
      puVar6 = &DAT_ffffffff81b06c30;
      if (bVar9) {
        puVar6 = &DAT_ffffffff81b06d10;
      }
      lVar8 = 0;
      uVar7 = 1;
      while (param_3[2] != puVar5[lVar8]) {
        lVar8 = (long)(int)uVar7;
        bVar9 = uVar4 <= uVar7;
        uVar7 = uVar7 + 1;
        if (bVar9) {
          return 0x16;
        }
      }
      uVar4 = param_3[2] | *(uint *)(puVar6 + (ulong)(uint)param_3[1] * 4);
      if (*param_3 == 0) {
        iVar2 = FUN_ffffffff80ead9c0(uVar4);
        param_3[3] = iVar2;
      }
      else {
        FUN_ffffffff80eadb10(uVar4,param_3[3]);
      }
    }
    else {
      if (param_2 != 0xc0185406) {
        return 0x16;
      }
      if (*param_3 == 0) {
        uVar3 = rdmsr(0xe7);
        *(undefined8 *)(param_3 + 4) = uVar3;
        uVar3 = rdmsr(0xe8);
        *(undefined8 *)(param_3 + 2) = uVar3;
      }
      else {
        wrmsr(0xe7,0);
        wrmsr(0xe8,0);
      }
    }
    goto LAB_ffffffff80bd8871;
  }
switchD_ffffffff80bd8556_caseD_c0105404:
  return uVar3;
LAB_ffffffff80bd8717:
  if (*param_3 == 0) goto LAB_ffffffff80bd8863;
  FUN_ffffffff80bf43d0(iVar2,param_3[2]);
  goto LAB_ffffffff80bd8871;
}

