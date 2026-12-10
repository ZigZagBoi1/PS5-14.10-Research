// ioctl__gvmlog @ ffffffff809d3d30  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4 ioctl__gvmlog(undefined8 param_1,long param_2,uint *param_3,uint param_4,long param_5)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  undefined4 uVar5;
  undefined8 uVar6;
  uint uVar7;
  char *pcVar8;
  uint uVar9;
  uint local_3c;
  long local_38;
  
  uVar5 = 0xd;
  local_38 = __stack_chk_guard;
  if (0xc < DAT_ffffffff83c70510) goto LAB_ffffffff809d3db9;
  DAT_ffffffff83c7050c = (DAT_ffffffff83c7050c & 0xfffffffe | param_4 >> 2 & 1) ^ 1;
  lVar1 = *(long *)(*(long *)(param_5 + 8) + 0x200);
  FUN_ffffffff804ce460(lVar1,0,0);
  uVar7 = *(uint *)(lVar1 + 0x1ec);
  FUN_ffffffff804ce4d0(lVar1,0,0);
  if (0xf < uVar7) goto LAB_ffffffff809d3db9;
  if (0xc004ba03 < param_2) {
    if (param_2 < 0xc008ba0e) {
      switch(param_2) {
      case 0xc004ba04:
        if (DAT_ffffffff83c70510 < 9) {
          uVar7 = *param_3;
          iVar3 = FUN_ffffffff809d4ab0(uVar7,&DAT_ffffffff83c70518);
          uVar9 = 0x20;
          if (0x20 < uVar7) {
            uVar9 = uVar7;
          }
          iVar4 = FUN_ffffffff809d4ab0(uVar9 >> 2,&DAT_ffffffff83c74910);
          uVar5 = 0x16;
          if (iVar4 == 0 && iVar3 == 0) {
            uVar5 = 0;
          }
        }
        break;
      case 0xc004ba05:
      case 0xc004ba06:
      case 0xc004ba07:
      case 0xc004ba08:
      case 0xc004ba09:
      case 0xc004ba0a:
      case 0xc004ba0b:
      case 0xc004ba0d:
      case 0xc004ba0e:
      case 0xc004ba0f:
      case 0xc004ba10:
      case 0xc004ba11:
      case 0xc004ba12:
      case 0xc004ba13:
      case 0xc004ba14:
      case 0xc004ba15:
      case 0xc004ba17:
switchD_ffffffff809d3e04_caseD_2000ba04:
        FUN_ffffffff809d2f90(0,"Invalid ioctl command ! \n");
        uVar5 = 0x19;
        break;
      case 0xc004ba0c:
        if (DAT_ffffffff83c70510 < 9) {
          uVar5 = 0;
          mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
          FUN_ffffffff809d4a00(param_3);
          goto LAB_ffffffff809d434b;
        }
        break;
      case 0xc004ba16:
        if (DAT_ffffffff83c70510 < 5) {
          mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
          uVar5 = FUN_ffffffff809d49c0(*param_3);
          goto LAB_ffffffff809d42fa;
        }
        break;
      case 0xc004ba18:
        if (DAT_ffffffff83c70510 < 5) {
          uVar5 = 0;
          *param_3 = DAT_ffffffff83c70538;
        }
        break;
      default:
        if (param_2 != 0xc008ba0d) goto switchD_ffffffff809d3e04_caseD_2000ba04;
        if (DAT_ffffffff83c70510 < 9) {
          mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
          uVar6 = DAT_ffffffff83c70550;
          goto LAB_ffffffff809d4341;
        }
      }
    }
    else {
      switch(param_2) {
      case 0xc010ba05:
        if (DAT_ffffffff83c70510 < 9) {
          FUN_ffffffff809d4be0();
          iVar3 = FUN_ffffffff809d4690(*(undefined8 *)param_3,0x400000,&local_3c);
          uVar5 = 0;
          uVar7 = 0;
          if (iVar3 == 0) {
            uVar7 = local_3c;
          }
          param_3[2] = uVar7;
        }
        break;
      case 0xc010ba06:
      case 0xc010ba07:
      case 0xc010ba08:
      case 0xc010ba09:
      case 0xc010ba0b:
      case 0xc010ba0c:
      case 0xc010ba0d:
      case 0xc010ba0e:
      case 0xc010ba0f:
      case 0xc010ba10:
      case 0xc010ba11:
      case 0xc010ba12:
      case 0xc010ba13:
      case 0xc010ba14:
      case 0xc010ba16:
        goto switchD_ffffffff809d3e04_caseD_2000ba04;
      case 0xc010ba0a:
        if (DAT_ffffffff83c70510 < 9) {
          mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
          uVar5 = FUN_ffffffff809d4940(uVar7,param_3);
LAB_ffffffff809d42fa:
          mtx_unlock_flags(&DAT_ffffffff83c74a38,0,0,0);
          if (__stack_chk_guard == local_38) {
            return uVar5;
          }
          goto LAB_ffffffff809d4375;
        }
        break;
      case 0xc010ba15:
        if (DAT_ffffffff83c70510 < 5) {
          mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
          uVar5 = FUN_ffffffff809d4940((uint)((ulong)*(undefined8 *)param_3 >> 0x2c) & 0xf);
          goto LAB_ffffffff809d42fa;
        }
        break;
      case 0xc010ba17:
        if (DAT_ffffffff83c70510 < 5) {
          ref_gbase_invalidate_tlb_range
                    (uVar7,*(long *)param_3,*(long *)(param_3 + 2) - *(long *)param_3);
          uVar5 = 0;
          FUN_ffffffff809d2f90
                    (1,"Range TLBi from gvmlog module  range:[%lx, %lx)  size:0x%lx \n",
                     *(long *)param_3,*(long *)(param_3 + 2),
                     *(long *)(param_3 + 2) - *(long *)param_3);
        }
        break;
      default:
        if (param_2 == 0xc008ba0e) {
          if (DAT_ffffffff83c70510 < 9) {
            mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
            uVar6 = DAT_ffffffff83c70558;
LAB_ffffffff809d4341:
            uVar5 = 0;
            *(undefined8 *)param_3 = uVar6;
            goto LAB_ffffffff809d434b;
          }
        }
        else {
          if (param_2 != 0xc028ba06) goto switchD_ffffffff809d3e04_caseD_2000ba04;
          if (DAT_ffffffff83c70510 < 9) {
            FUN_ffffffff809d4be0();
            uVar5 = 0;
            mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
            spinlock_enter(&DAT_ffffffff83c74a58,0,0,0);
            *(undefined8 *)(param_3 + 2) = DAT_ffffffff83c70568;
            *(undefined8 *)param_3 = DAT_ffffffff83c70560;
            *(undefined8 *)(param_3 + 6) = DAT_ffffffff83c70578;
            *(undefined8 *)(param_3 + 4) = DAT_ffffffff83c70570;
            *(undefined8 *)(param_3 + 8) = DAT_ffffffff83c70580;
            spinlock_exit(&DAT_ffffffff83c74a58,0,0,0);
            goto LAB_ffffffff809d434b;
          }
        }
      }
    }
    goto LAB_ffffffff809d3db9;
  }
  switch(param_2) {
  case 0x2000ba01:
    mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
    if (8 < DAT_ffffffff83c70510) goto LAB_ffffffff809d434b;
    FUN_ffffffff809d3020(uVar7,0);
    mtx_unlock_flags(&DAT_ffffffff83c74a38,0,0,0);
    pcVar8 = "Start Time %ld \n";
    uVar6 = DAT_ffffffff83c70550;
LAB_ffffffff809d4220:
    FUN_ffffffff809d2f90(4,pcVar8,uVar6);
    uVar5 = 0;
    break;
  case 0x2000ba02:
    mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
    if (DAT_ffffffff83c70510 < 9) {
      FUN_ffffffff809d30c0();
      mtx_unlock_flags(&DAT_ffffffff83c74a38,0,0,0);
      pcVar8 = "Stop Time %ld \n";
      uVar6 = DAT_ffffffff83c70558;
      goto LAB_ffffffff809d4220;
    }
    goto LAB_ffffffff809d434b;
  case 0x2000ba03:
    mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
    uVar5 = 0xd;
    if ((DAT_ffffffff83c70510 < 0xd) && (uVar5 = 1, DAT_ffffffff83c70530 == 0)) {
      uVar5 = 0;
      DAT_ffffffff83c70520 = DAT_ffffffff83c70524;
    }
LAB_ffffffff809d434b:
    mtx_unlock_flags(&DAT_ffffffff83c74a38,0,0,0);
    break;
  default:
    goto switchD_ffffffff809d3e04_caseD_2000ba04;
  case 0x2000ba07:
    if (DAT_ffffffff83c70510 < 0xd) {
      FUN_ffffffff809d4be0();
      FUN_ffffffff809d4380(1,1);
      uVar5 = 0;
    }
    break;
  case 0x2000ba08:
    if (DAT_ffffffff83c70510 < 9) {
      FUN_ffffffff809d4c90();
      uVar5 = 0;
    }
    break;
  case 0x2000ba09:
    if (DAT_ffffffff83c70510 < 9) {
      FUN_ffffffff809d4660();
      uVar5 = 0;
    }
    break;
  case 0x2000ba0b:
    if (DAT_ffffffff83c70510 < 9) {
      mtx_lock_flags(&DAT_ffffffff83c74a38,0,0,0);
      uVar5 = FUN_ffffffff809d49c0(uVar7);
      goto LAB_ffffffff809d42fa;
    }
    break;
  case 0x2000ba14:
    if (DAT_ffffffff83c70510 < 5) {
      FUN_ffffffff809d4cf0();
      uVar5 = 0;
    }
    break;
  case 0x2000ba19:
    if (DAT_ffffffff83c70510 < 9) {
      FUN_ffffffff809d4630();
      uVar5 = 0;
    }
    break;
  case 0x2000ba1a:
    if (DAT_ffffffff83c70510 < 9) {
      FUN_ffffffff809d4cc0();
      uVar5 = 0;
    }
    break;
  case 0x2000ba1b:
    if (DAT_ffffffff83c70510 < 9) {
      FUN_ffffffff809d4600();
      uVar5 = 0;
    }
  }
LAB_ffffffff809d3db9:
  if (__stack_chk_guard == local_38) {
    return uVar5;
  }
LAB_ffffffff809d4375:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}

