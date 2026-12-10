// ioctl__driveauth @ ffffffff8095bdd0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg */

int ioctl__driveauth(undefined8 param_1,long param_2,short *param_3,undefined8 param_4,long param_5)

{
  short sVar1;
  code *pcVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  undefined8 uVar6;
  long lVar7;
  undefined8 uVar8;
  undefined *puVar9;
  uint uVar10;
  int iVar11;
  int *local_640;
  undefined1 local_638 [32];
  undefined1 local_618 [736];
  undefined1 local_338 [768];
  long local_38;
  
  local_38 = __stack_chk_guard;
  iVar3 = FUN_ffffffff806a4c60(&local_640);
  if (iVar3 != 0) {
    printf("ERROR: %s(%d) devfs_get_cdevpriv() failed. ret=%d\n","driveauth_ioctl",0x119,iVar3);
    goto LAB_ffffffff8095bf9c;
  }
  iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar3 == 0) {
    iVar3 = 1;
    goto LAB_ffffffff8095bf9c;
  }
  mtx_lock_flags(&DAT_ffffffff83bdae38,0,0,0);
  iVar11 = DAT_ffffffff83bdae10;
  if ((*local_640 != DAT_ffffffff83bdae14) || (local_640[1] != DAT_ffffffff83bdae18)) {
    mtx_unlock_flags(&DAT_ffffffff83bdae38,0,0,0);
    iVar3 = 4;
    goto LAB_ffffffff8095bf9c;
  }
  mtx_unlock_flags(&DAT_ffffffff83bdae38,0,0,0);
  iVar3 = 4;
  if (iVar11 != 2) goto LAB_ffffffff8095bf9c;
  iVar11 = -3;
  switch(param_2) {
  case 0xc0285301:
    uVar4 = *(uint *)(param_3 + 2);
    uVar5 = 0x800f0e16;
    if ((((uVar4 < 0x301) && (uVar10 = *(uint *)(param_3 + 8), uVar10 < 0x301)) &&
        ((uVar4 == 0 || (*(long *)(param_3 + 4) != 0)))) &&
       ((uVar10 == 0 || (*(long *)(param_3 + 0xc) != 0)))) {
      if (uVar4 != 0) {
        iVar3 = FUN_ffffffff8095c750(*(undefined8 *)(param_3 + 4),local_338);
        uVar5 = 0x800f0e0c;
        if (iVar3 != 0) goto LAB_ffffffff8095c4b9;
        uVar10 = *(uint *)(param_3 + 8);
      }
      sVar1 = *param_3;
      if ((sVar1 == 0x11) || (sVar1 == 0xf)) {
        uVar5 = 0x800f0e16;
        if (uVar10 != 0x20) goto LAB_ffffffff8095c4b9;
        uVar10 = 0x30;
        param_3[8] = 0x30;
        param_3[9] = 0;
      }
      uVar4 = _sceSblDriveauthSmDriveData
                        (DAT_ffffffff82447a80,sVar1,local_338,*(undefined4 *)(param_3 + 2),local_638
                         ,uVar10,param_3[1],&DAT_ffffffff83bdade8);
      if (uVar4 == 0) {
        iVar3 = *(int *)(param_3 + 8);
        uVar5 = 0;
        if (iVar3 == 0) goto LAB_ffffffff8095c4b9;
        if (*param_3 == 0x11) {
          puVar9 = &DAT_ffffffff83bdae70;
          DAT_ffffffff83bdae60 = 2;
LAB_ffffffff8095c5d1:
          memcpy(puVar9,local_618,0x10);
          iVar3 = *(int *)(param_3 + 8) + -0x10;
          *(int *)(param_3 + 8) = iVar3;
        }
        else if (*param_3 == 0xf) {
          puVar9 = &DAT_ffffffff83bdae80;
          DAT_ffffffff83bdae60 = 1;
          goto LAB_ffffffff8095c5d1;
        }
        iVar3 = FUN_ffffffff8095c7a0(local_638,*(undefined8 *)(param_3 + 0xc),iVar3);
        uVar4 = 0x800f0e0c;
        if (iVar3 == 0) goto LAB_ffffffff8095c4b9;
      }
      else if (0xffffff00 < uVar4) {
        uVar5 = 0x800f0e00 - uVar4;
        goto LAB_ffffffff8095c4b9;
      }
      uVar5 = uVar4;
LAB_ffffffff8095c4b2:
      printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x79,uVar5);
    }
    goto LAB_ffffffff8095c4b9;
  default:
    goto switchD_ffffffff8095becf_caseD_c0285302;
  case 0xc028530a:
    uVar5 = 0x800f0e16;
    if ((0xf < *(uint *)(param_3 + 8)) && (*(long *)(param_3 + 0xc) != 0)) {
      uVar5 = _sceSblDriveauthSmGetPairingNonce
                        (local_338,DAT_ffffffff82447a80,&DAT_ffffffff83bdade8);
      if (uVar5 != 0) goto LAB_ffffffff8095c2bb;
      uVar8 = *(undefined8 *)(param_3 + 0xc);
      uVar6 = 0x10;
LAB_ffffffff8095c48d:
      iVar3 = FUN_ffffffff8095c7a0(local_338,uVar8,uVar6);
      uVar5 = 0x800f0e0c;
      if (iVar3 != 0) goto LAB_ffffffff8095c4b2;
      uVar5 = 0;
    }
    goto LAB_ffffffff8095c4b9;
  case 0xc028530b:
  case 0xc0285314:
    uVar5 = 0x800f0e16;
    if ((((0xdf < *(uint *)(param_3 + 2)) && (0x187 < *(uint *)(param_3 + 8))) &&
        (*(long *)(param_3 + 4) != 0)) && (*(long *)(param_3 + 0xc) != 0)) {
      iVar3 = FUN_ffffffff8095c750(*(long *)(param_3 + 4),local_638,0xe0);
      uVar5 = 0x800f0e0c;
      if (iVar3 == 0) {
        uVar5 = _sceSblDriveauthSmGetPairingRequest
                          (local_638,local_338,param_2 == 0xc0285314,DAT_ffffffff82447a80,
                           &DAT_ffffffff83bdade8);
        if (uVar5 == 0) {
          iVar3 = FUN_ffffffff8095c7a0(local_338,*(undefined8 *)(param_3 + 0xc),0x188);
          uVar5 = 0x800f0e0c;
          if (iVar3 != 0) goto LAB_ffffffff8095c50e;
          param_3[0x10] = 0;
          param_3[0x11] = 0;
        }
        else {
          if (uVar5 < 0xffffff01) {
LAB_ffffffff8095c50e:
            printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x79,uVar5);
            goto LAB_ffffffff8095c52b;
          }
          *(uint *)(param_3 + 0x10) = -0x7ff0f200 - uVar5;
        }
        break;
      }
    }
LAB_ffffffff8095c52b:
    *(uint *)(param_3 + 0x10) = uVar5;
    break;
  case 0xc028530c:
  case 0xc0285315:
    uVar5 = 0x800f0e16;
    if ((0x15f < *(uint *)(param_3 + 2)) && (*(long *)(param_3 + 4) != 0)) {
      iVar3 = FUN_ffffffff8095c750(*(long *)(param_3 + 4),local_338,0x160);
      uVar5 = 0x800f0e0c;
      if (iVar3 == 0) {
        uVar5 = _sceSblDriveauthSmSetPairingInfo
                          (local_338,param_2 == 0xc0285315,DAT_ffffffff82447a80);
joined_r0xffffffff8095c18b:
        if (uVar5 < 0xffffff01) goto LAB_ffffffff8095c43f;
        goto LAB_ffffffff8095c3c2;
      }
    }
    goto LAB_ffffffff8095c469;
  case 0xc028530d:
    uVar5 = 0x800f0e16;
    if ((0x11f < *(uint *)(param_3 + 2)) && (*(long *)(param_3 + 4) != 0)) {
      iVar3 = FUN_ffffffff8095c750(*(long *)(param_3 + 4),local_338,0x120);
      uVar5 = 0x800f0e0c;
      if (iVar3 == 0) {
        uVar5 = _sceSblDriveauthSmSetHostKey(local_338,DAT_ffffffff82447a80,&DAT_ffffffff83bdade8);
        goto joined_r0xffffffff8095c18b;
      }
    }
    goto LAB_ffffffff8095c469;
  case 0xc028530e:
    uVar5 = 0x800f0e16;
    if ((*(long *)(param_3 + 4) != 0) && (*(int *)(param_3 + 2) == 0x20)) {
      iVar3 = FUN_ffffffff8095c750(*(long *)(param_3 + 4),local_338,0x20);
      uVar5 = 0x800f0e0c;
      if (iVar3 == 0) {
        uVar5 = _sceSblDriveauthSmRemoveDiscKey
                          (DAT_ffffffff82447a80,local_338,&DAT_ffffffff83bdade8);
        if (uVar5 != 0) {
          if (0xffffff00 < uVar5) goto LAB_ffffffff8095c3c2;
          goto LAB_ffffffff8095c447;
        }
        if (DAT_ffffffff83bdae60 == 2) {
          puVar9 = &DAT_ffffffff83bdae70;
LAB_ffffffff8095c59b:
          bzero(puVar9,0x10);
        }
        else if (DAT_ffffffff83bdae60 == 1) {
          puVar9 = &DAT_ffffffff83bdae80;
          goto LAB_ffffffff8095c59b;
        }
        DAT_ffffffff83bdae60 = 0;
        goto LAB_ffffffff8095c5af;
      }
    }
    goto LAB_ffffffff8095c469;
  case 0xc028530f:
    lVar7 = *(long *)(param_3 + 0xc);
    if ((lVar7 == 0) || (*(int *)(param_3 + 8) != 0x10)) goto LAB_ffffffff8095c433;
    if (DAT_ffffffff83bdae60 != 2) {
LAB_ffffffff8095c471:
      param_3[0x10] = 0xe28;
      param_3[0x11] = -0x7ff1;
      break;
    }
    puVar9 = &DAT_ffffffff83bdae70;
LAB_ffffffff8095c415:
    iVar3 = FUN_ffffffff8095c7a0(puVar9,lVar7,0x10);
    if (iVar3 == 0) {
      param_3[0x10] = 0;
      param_3[0x11] = 0;
    }
    else {
      param_3[0x10] = 0xe0c;
      param_3[0x11] = -0x7ff1;
    }
    break;
  case 0xc0285310:
    lVar7 = *(long *)(param_3 + 0xc);
    if ((lVar7 != 0) && (*(int *)(param_3 + 8) == 0x10)) {
      if (DAT_ffffffff83bdae60 != 1) goto LAB_ffffffff8095c471;
      puVar9 = &DAT_ffffffff83bdae80;
      goto LAB_ffffffff8095c415;
    }
LAB_ffffffff8095c433:
    param_3[0x10] = 0xe16;
    param_3[0x11] = -0x7ff1;
    break;
  case 0xc0285311:
    uVar5 = 0x800f0e16;
    if ((0x1f < *(uint *)(param_3 + 8)) && (*(long *)(param_3 + 0xc) != 0)) {
      uVar5 = _sceSblDriveauthSmGetHostCertId(local_338,DAT_ffffffff82447a80,&DAT_ffffffff83bdade8);
joined_r0xffffffff8095c114:
      if (uVar5 == 0) {
        uVar8 = *(undefined8 *)(param_3 + 0xc);
        uVar6 = 0x20;
        goto LAB_ffffffff8095c48d;
      }
LAB_ffffffff8095c2bb:
      if (0xffffff00 < uVar5) {
        *(uint *)(param_3 + 0x10) = -0x7ff0f200 - uVar5;
        break;
      }
      goto LAB_ffffffff8095c4b2;
    }
    goto LAB_ffffffff8095c4b9;
  case 0xc0285312:
    uVar5 = 0x800f0e16;
    if ((*(int *)(param_3 + 2) == 0x120) && (*(long *)(param_3 + 4) != 0)) {
      iVar3 = FUN_ffffffff8095c750(*(long *)(param_3 + 4),local_338,0x120);
      uVar5 = 0x800f0e0c;
      if (iVar3 == 0) {
        uVar5 = _sceSblDriveauthSmVerifyVersionInfo
                          (local_338,DAT_ffffffff82447a80,&DAT_ffffffff83bdade8);
        goto joined_r0xffffffff8095c18b;
      }
    }
    goto LAB_ffffffff8095c469;
  case 0xc0285313:
    uVar5 = 0x800f0e16;
    if ((0x1f < *(uint *)(param_3 + 8)) && (*(long *)(param_3 + 0xc) != 0)) {
      uVar5 = _sceSblDriveauthSmGetVersionNonce
                        (local_338,DAT_ffffffff82447a80,&DAT_ffffffff83bdade8);
      goto joined_r0xffffffff8095c114;
    }
LAB_ffffffff8095c4b9:
    *(uint *)(param_3 + 0x10) = uVar5;
    break;
  case 0xc0285316:
    uVar5 = 0x800f0e16;
    if ((*(int *)(param_3 + 2) == 0xe0) && (*(long *)(param_3 + 4) != 0)) {
      iVar3 = FUN_ffffffff8095c750(*(long *)(param_3 + 4),local_338,0xe0);
      uVar5 = 0x800f0e0c;
      if (iVar3 == 0) {
        uVar5 = _sceSblDriveauthSmRestorePairingInfo
                          (local_338,DAT_ffffffff82447a80,&DAT_ffffffff83bdade8);
        goto joined_r0xffffffff8095c18b;
      }
    }
LAB_ffffffff8095c469:
    *(uint *)(param_3 + 0x10) = uVar5;
    break;
  case 0xc0285317:
    uVar5 = _sceSblDriveauthSmDeletePairingInfo(DAT_ffffffff82447a80,&DAT_ffffffff83bdade8);
    if (0xffffff00 < uVar5) {
LAB_ffffffff8095c3c2:
      *(uint *)(param_3 + 0x10) = -0x7ff0f200 - uVar5;
      break;
    }
LAB_ffffffff8095c43f:
    if (uVar5 != 0) {
LAB_ffffffff8095c447:
      printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x79,uVar5);
      goto LAB_ffffffff8095c469;
    }
LAB_ffffffff8095c5af:
    param_3[0x10] = 0;
    param_3[0x11] = 0;
  }
  iVar11 = 0;
switchD_ffffffff8095becf_caseD_c0285302:
  mtx_lock_flags(&DAT_ffffffff83bdae38,0,0,0);
  iVar3 = 4;
  if (DAT_ffffffff83bdae10 == 2) {
    iVar3 = iVar11;
  }
  mtx_unlock_flags(&DAT_ffffffff83bdae38,0,0,0);
LAB_ffffffff8095bf9c:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar3;
}

