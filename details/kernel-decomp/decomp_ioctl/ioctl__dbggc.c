// ioctl__dbggc @ ffffffff805477d0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__dbggc(undefined8 param_1,long param_2,uint *param_3)

{
  code *pcVar1;
  uint uVar2;
  int iVar3;
  ulong uVar4;
  long lVar5;
  uint local_38;
  undefined4 uStack_34;
  long local_30;
  long local_28;
  
  local_28 = __stack_chk_guard;
  uVar4 = FUN_ffffffff806a4c60(&local_30);
  if ((int)uVar4 != 0) goto LAB_ffffffff80547d20;
  sx_xlock(&DAT_ffffffff8369ea70,0,0,0);
  if (0xc00c854f < param_2) {
    if (param_2 < 0xc010858e) {
      if (param_2 < 0xc0108514) {
        if (param_2 == 0xc00c8550) {
          uVar2 = FUN_ffffffff805482b0(local_30,param_3);
        }
        else {
          if (param_2 != 0xc00c8554) {
            if (param_2 != 0xc0108504) goto switchD_ffffffff8054785f_caseD_c0048503;
            FUN_ffffffff80ade8a0(param_3,param_3 + 1,param_3 + 2,param_3 + 3);
            goto LAB_ffffffff80547d0a;
          }
          uVar2 = FUN_ffffffff80548ae0(local_30,param_3);
        }
      }
      else if (param_2 < 0xc0108553) {
        if (param_2 == 0xc0108514) {
          uVar2 = ref_gbase_query_current_fragment_size
                            (*(undefined4 *)(local_30 + 0x23c),*(undefined8 *)param_3,&local_38);
          if (uVar2 == 0) {
            *(ulong *)(param_3 + 2) = CONCAT44(uStack_34,local_38);
          }
        }
        else {
          if (param_2 != 0xc0108552) goto switchD_ffffffff8054785f_caseD_c0048503;
          uVar2 = FUN_ffffffff805483e0(local_30,param_3);
        }
      }
      else {
        if (param_2 != 0xc0108553) {
          if (param_2 == 0xc0108578) {
            lVar5 = FUN_ffffffff8053ddd0(*(undefined4 *)(local_30 + 0x240));
            if (lVar5 == 0) goto LAB_ffffffff80547c9e;
            *(undefined8 *)(lVar5 + 0x558) = *(undefined8 *)param_3;
            *(uint *)(lVar5 + 0x560) = param_3[2];
            goto LAB_ffffffff80547d0a;
          }
          goto switchD_ffffffff8054785f_caseD_c0048503;
        }
        uVar2 = FUN_ffffffff80548750(local_30,param_3);
      }
    }
    else if (param_2 < 0xc0188540) {
      if (param_2 == 0xc010858e) {
        uVar2 = dbggc_wfdebug_set_wavefront_execution_logger
                          (*(undefined4 *)(local_30 + 0x240),*(undefined8 *)param_3,
                           *(undefined8 *)(param_3 + 2));
      }
      else if (param_2 == 0xc0148551) {
        uVar2 = FUN_ffffffff80548380(local_30,param_3);
      }
      else {
        if (param_2 != 0xc0188515) goto switchD_ffffffff8054785f_caseD_c0048503;
        uVar2 = FUN_ffffffff805480e0(*(undefined4 *)(local_30 + 0x23c),param_3);
      }
    }
    else if (param_2 < 0xc020858f) {
      if (param_2 == 0xc0188540) {
        FUN_ffffffff80548250(param_3);
        goto LAB_ffffffff80547d0a;
      }
      if (param_2 != 0xc0208505) goto switchD_ffffffff8054785f_caseD_c0048503;
      iVar3 = FUN_ffffffff807eb560();
      uVar2 = 1;
      if (((iVar3 != 0) && (param_3[1] == 0x6e010000)) && (*param_3 == 0)) {
        local_38 = 0;
        iVar3 = FUN_ffffffff80d0f0a0(0x6e010000,&local_38);
        uVar2 = 0x16;
        if (iVar3 == 0) {
          param_3[2] = local_38;
          goto LAB_ffffffff80547d0a;
        }
      }
    }
    else if (param_2 == 0xc020858f) {
      uVar2 = FUN_ffffffff80548b70(local_30,param_3);
    }
    else {
      if (param_2 != 0xc108853c) goto switchD_ffffffff8054785f_caseD_c0048503;
      uVar2 = FUN_ffffffff80548120(local_30,param_3);
    }
    goto LAB_ffffffff80547d0c;
  }
  if (0xc004853d < param_2) {
    if (param_2 < 0xc004858d) {
      if (param_2 == 0xc004853e) {
        uVar2 = 0;
        if (*param_3 == 0) goto LAB_ffffffff80547d0c;
        FUN_ffffffff80e45630();
      }
      else {
        if (param_2 != 0xc004858c) goto switchD_ffffffff8054785f_caseD_c0048503;
        FUN_ffffffff8059a650(*(undefined4 *)(local_30 + 0x240));
      }
      goto LAB_ffffffff80547d0a;
    }
    if (param_2 == 0xc004858d) {
      iVar3 = dbggc_wfdebug_gpuoverview_get_num_wavefronts(*(undefined4 *)(local_30 + 0x240));
      uVar2 = 0;
      *param_3 = (uint)(iVar3 != 0);
    }
    else {
      if (param_2 == 0xc0088529) {
        FUN_ffffffff8082c600(param_3);
        goto LAB_ffffffff80547d0a;
      }
      if (param_2 != 0xc00c853d) goto switchD_ffffffff8054785f_caseD_c0048503;
      uVar2 = FUN_ffffffff805481e0(local_30,param_3);
    }
    goto LAB_ffffffff80547d0c;
  }
  if (param_2 < 0x80048584) {
    if (param_2 == 0x40048583) {
      uVar2 = FUN_ffffffff80bf3570(0x27e8);
      *param_3 = uVar2 >> 1 & 1;
      goto LAB_ffffffff80547d0a;
    }
    if (param_2 == 0x40108596) {
      lVar5 = FUN_ffffffff8053ddd0(*(undefined4 *)(local_30 + 0x240));
      if (lVar5 != 0) {
        *(undefined8 *)param_3 = *(undefined8 *)(lVar5 + 0x538);
        *(undefined8 *)(param_3 + 2) = *(undefined8 *)(lVar5 + 0x540);
        goto LAB_ffffffff80547d0a;
      }
LAB_ffffffff80547c9e:
      uVar2 = 1;
    }
    else {
      if (param_2 != 0x80048582) goto switchD_ffffffff8054785f_caseD_c0048503;
      uVar2 = 1;
      if ((*(int *)(local_30 + 0x23c) == 1) && (uVar2 = 0x16, *param_3 < 2)) {
        FUN_ffffffff80bf43d0(0x310f);
        goto LAB_ffffffff80547d0a;
      }
    }
    goto LAB_ffffffff80547d0c;
  }
  switch(param_2) {
  case 0xc0048500:
    uVar2 = FUN_ffffffff80b66b40(*(undefined4 *)(local_30 + 0x23c));
    break;
  case 0xc0048501:
    uVar2 = FUN_ffffffff80b66bd0(*(undefined4 *)(local_30 + 0x23c));
    break;
  case 0xc0048502:
    if (*param_3 == 0) {
      uVar2 = 0x10;
      if (DAT_ffffffff8369ea60 == 0) {
        DAT_ffffffff8369ea60 = local_30;
        goto LAB_ffffffff80547cff;
      }
    }
    else {
      uVar2 = 0;
      if (local_30 == DAT_ffffffff8369ea60) {
        DAT_ffffffff8369ea60 = 0;
LAB_ffffffff80547cff:
        DAT_ffffffff8369e9e0 = 0;
        goto LAB_ffffffff80547d0a;
      }
    }
    break;
  case 0xc0048503:
  case 0xc0048504:
  case 0xc0048505:
  case 0xc0048506:
  case 0xc0048507:
  case 0xc0048508:
  case 0xc0048509:
  case 0xc004850a:
  case 0xc004850b:
  case 0xc004850c:
  case 0xc004850d:
  case 0xc004850e:
  case 0xc004850f:
  case 0xc0048510:
  case 0xc0048511:
  case 0xc0048512:
  case 0xc0048513:
  case 0xc0048514:
  case 0xc0048515:
  case 0xc0048516:
  case 0xc0048517:
  case 0xc0048518:
  case 0xc0048519:
  case 0xc004851a:
  case 0xc004851b:
  case 0xc004851c:
  case 0xc004851d:
  case 0xc004851e:
  case 0xc004851f:
  case 0xc0048520:
  case 0xc0048521:
  case 0xc0048522:
  case 0xc0048523:
  case 0xc0048524:
  case 0xc0048525:
  case 0xc0048526:
  case 0xc0048527:
  case 0xc0048529:
switchD_ffffffff8054785f_caseD_c0048503:
    printf("[dbggc] Unknown IOCTL (0x%lx) detected\n",param_2);
    uVar2 = 0x16;
    break;
  case 0xc0048528:
    FUN_ffffffff8082c5f0(param_3);
    goto LAB_ffffffff80547d0a;
  case 0xc004852a:
    FUN_ffffffff8082c650(param_3);
LAB_ffffffff80547d0a:
    uVar2 = 0;
    break;
  default:
    if (param_2 != 0x80048584) goto switchD_ffffffff8054785f_caseD_c0048503;
    uVar2 = 0x16;
    if (*param_3 < 2) {
      FUN_ffffffff80c00050();
      goto LAB_ffffffff80547d0a;
    }
  }
LAB_ffffffff80547d0c:
  uVar4 = (ulong)uVar2;
  sx_xunlock(&DAT_ffffffff8369ea70,0,0);
LAB_ffffffff80547d20:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar4;
}

