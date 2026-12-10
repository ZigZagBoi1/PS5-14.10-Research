// ioctl__vcn @ ffffffff8069fd90  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: gpKmdIoctl (C:lone-identifier) */

uint ioctl__vcn(long param_1,long param_2,int *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  long lVar7;
  undefined8 uVar8;
  long lVar9;
  undefined8 uVar10;
  int local_60 [2];
  int local_58;
  int *local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (((param_1 == 0) || (param_5 == 0)) || (lVar2 = *(long *)(param_1 + 0xa8), lVar2 == 0)) {
    printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,0x4a4,0);
    uVar5 = 0x58;
    goto LAB_ffffffff8069fe5a;
  }
  if (param_3 == (int *)0x0) {
    printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,0x4bf,0);
    uVar5 = 5000;
    goto LAB_ffffffff8069fe5a;
  }
  FUN_ffffffff80bc2fa0(lVar2,"gpKmdIoctl",0x4c5);
  if (*(int *)(lVar2 + 0x20) != 0) {
    printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,0x4cc);
    FUN_ffffffff80874730(lVar2,"gpKmdIoctl",0x677);
    uVar5 = 0x1389;
    goto LAB_ffffffff8069fe5a;
  }
  iVar4 = strncmp(param_1 + 0xe0,"uvd_bgt",7);
  if (iVar4 == 0) {
    uVar5 = FUN_ffffffff80a14a70(lVar2 + 0xc6f60,param_2,param_3);
    goto LAB_ffffffff8069ffc6;
  }
  local_40 = (int *)0x0;
  iVar4 = FUN_ffffffff806a4c60(&local_40);
  if (iVar4 != 0) {
    uVar8 = 0x4df;
LAB_ffffffff8069feef:
    printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,uVar8,(long)iVar4);
    uVar5 = 0x13bb;
    goto LAB_ffffffff8069ffc6;
  }
  if (((*(int *)(lVar2 + 0xdc0) != 0) && (*(int *)(lVar2 + 0xdc4) == 0)) && (local_40[0x13c5] == 0))
  {
    uVar8 = 0x4ec;
LAB_ffffffff8069ff52:
    param_2 = 0;
LAB_ffffffff8069ff55:
    printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,uVar8,param_2);
    uVar5 = 0x13a6;
    goto LAB_ffffffff8069ffc6;
  }
  if (*local_40 == 1) {
    if (local_40[0xa10] == 0) {
      uVar5 = 0x13a9;
      if ((local_40[0xa12] == 0) && (uVar5 = 0x13a8, local_40[0xa11] == 0)) {
        if (param_2 < 0x800c8312) {
          if (param_2 != 0x20008321) {
            if (param_2 == 0x4008830b) {
LAB_ffffffff806a018f:
              *param_3 = 0x7000000;
              param_3[1] = *(int *)(lVar2 + 0x3c);
              uVar5 = 0;
            }
            else {
              if (param_2 != 0x4008830c) goto LAB_ffffffff806a04a9;
              iVar4 = FUN_ffffffff806a3b90();
              *param_3 = iVar4;
              iVar4 = FUN_ffffffff806a3c50();
              param_3[1] = iVar4;
              uVar5 = 0;
            }
            goto LAB_ffffffff8069ffc6;
          }
        }
        else {
          if (param_2 < 0x8028831f) {
            if (param_2 == 0x800c8312) goto LAB_ffffffff806a01ed;
            lVar7 = 0x80188320;
          }
          else {
            if (param_2 == 0x8028831f) goto LAB_ffffffff806a0310;
            lVar7 = 0x8288831e;
          }
          if (param_2 != lVar7) {
LAB_ffffffff806a04a9:
            uVar8 = 0x51d;
            goto LAB_ffffffff8069ff55;
          }
        }
        goto LAB_ffffffff806a0310;
      }
      goto LAB_ffffffff8069ffc6;
    }
    uVar8 = 0x4f7;
LAB_ffffffff8069ffb7:
    uVar10 = 0;
LAB_ffffffff8069ffba:
    printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,uVar8,uVar10);
    uVar5 = 0x13ba;
  }
  else {
    if (local_40[0xa10] != 0) {
      uVar8 = 0x526;
      goto LAB_ffffffff8069ffb7;
    }
    if (param_2 < 0x800c8312) {
      if (param_2 == 0x20008315) {
        uVar5 = local_40[0xa08];
        if ((uVar5 & 0xfffffffe) != 2) {
          uVar8 = 0x5dc;
          goto LAB_ffffffff806a058a;
        }
        uVar5 = FUN_ffffffff80a09810(lVar2);
        if (uVar5 != 0) goto LAB_ffffffff8069ffc6;
LAB_ffffffff806a0769:
        local_40[0xa08] = 2;
        uVar5 = 0;
        goto LAB_ffffffff8069ffc6;
      }
      if (param_2 != 0x2000831a) {
        if (param_2 == 0x4008830b) goto LAB_ffffffff806a018f;
LAB_ffffffff806a01cd:
        uVar8 = 0x542;
        goto LAB_ffffffff8069ff55;
      }
LAB_ffffffff806a0310:
      if (param_2 - 0x80188316U < 4) {
        uVar5 = FUN_ffffffff80a08460(lVar2,param_2);
        goto LAB_ffffffff8069ffc6;
      }
      uVar5 = 0;
      if (param_2 < 0x80188320) {
        if (param_2 == 0x2000831a) {
          uVar5 = ref_sceCodecKmdUvdHandlePartialFrame(lVar2);
        }
        else if (param_2 != 0x20008321) {
LAB_ffffffff806a03c2:
          printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,0x672,param_2);
          uVar5 = 0x2d;
        }
        goto LAB_ffffffff8069ffc6;
      }
      if (param_2 == 0x80188320) {
        if ((*(int *)(lVar2 + 0xdc0) == 0) || (*(int *)(lVar2 + 0xdc4) == 0)) {
LAB_ffffffff806a0699:
          uVar5 = FUN_ffffffff80a09aa0(lVar2,0x80188320,param_3);
        }
        else {
          iVar4 = FUN_ffffffff806a0800(*(undefined8 *)param_3,local_60);
          if (iVar4 == 0) {
            if (local_58 != 0 || local_60[0] != 0) goto LAB_ffffffff806a0699;
            uVar5 = 0x13a6;
            uVar8 = 0x663;
          }
          else {
            uVar5 = 0x13a7;
            uVar8 = 0x65c;
          }
          printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,uVar8,0);
        }
        goto LAB_ffffffff8069ffc6;
      }
      if (param_2 != 0x8028831f) {
        if (param_2 != 0x8288831e) goto LAB_ffffffff806a03c2;
        uVar5 = local_40[0xa08];
        if (uVar5 == 2) {
          if (local_40[0xa18] != 0) {
LAB_ffffffff806a054a:
            printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,0x61d);
            uVar8 = 0x61e;
            goto LAB_ffffffff806a0583;
          }
        }
        else if (uVar5 == 3) {
          if (local_40[0xa18] == 0) goto LAB_ffffffff806a054a;
        }
        else if (uVar5 != 5) {
          uVar8 = 0x616;
          goto LAB_ffffffff806a058a;
        }
        uVar5 = FUN_ffffffff80a09950(lVar2,param_3);
        if (uVar5 == 0) {
          if (local_40[0xa08] != 5) goto LAB_ffffffff806a0530;
LAB_ffffffff806a05fb:
          uVar5 = 0;
        }
        goto LAB_ffffffff8069ffc6;
      }
      uVar5 = local_40[0xa08];
      if ((uVar5 != 3) && (uVar5 != 5)) {
        uVar8 = 0x633;
        goto LAB_ffffffff806a058a;
      }
      if (local_40[0xa18] == 0) {
        uVar8 = 0x63a;
        goto LAB_ffffffff8069ffb7;
      }
      if (local_40[0xa18] != 1 || uVar5 != 5) {
        uVar5 = FUN_ffffffff80a09550(lVar2,param_3,uVar5 == 5);
        if (uVar5 != 0) goto LAB_ffffffff8069ffc6;
        if ((local_40[0xa08] == 3) && (local_40[0xa18] == 0)) goto LAB_ffffffff806a0769;
        goto LAB_ffffffff806a05fb;
      }
      uVar10 = 1;
      uVar8 = 0x643;
      goto LAB_ffffffff8069ffba;
    }
    if (param_2 - 0x80188316U < 4) goto LAB_ffffffff806a0310;
    if (param_2 == 0x800c8312) {
LAB_ffffffff806a01ed:
      uVar5 = local_40[0xa08];
      if (uVar5 == 1) {
        iVar1 = *param_3;
        iVar4 = param_3[1];
        iVar6 = param_3[2];
        local_40[0x13c5] = 0;
        if ((*local_40 == 0) && (iVar4 != 0)) {
          if (*(int *)(lVar2 + 0xdc0) != 0) {
            uVar8 = 0x575;
            lVar7 = 0;
LAB_ffffffff806a024e:
            printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,uVar8,lVar7);
            uVar5 = 0x13a7;
            goto LAB_ffffffff8069ffc6;
          }
          if (0 < *(int *)(lVar2 + 0x1020)) {
            uVar8 = 0x57c;
            goto LAB_ffffffff8069ff52;
          }
          lVar7 = (long)iVar6;
          lVar9 = 0;
          do {
            if ((((int *)(lVar2 + 0x1118 + lVar9) != local_40) &&
                (*(int *)(lVar2 + 0x3938 + lVar9) != 0)) && (*(int *)(lVar2 + 0x3958 + lVar9) == 0))
            {
              uVar8 = 0x589;
              goto LAB_ffffffff8069ff52;
            }
            lVar9 = lVar9 + 0x4f28;
          } while (lVar9 != 0xc5e40);
          if (iVar6 == -1) {
            iVar6 = 2;
          }
          else if (iVar6 - 5U < 0xfffffffc) {
            uVar8 = 0x598;
            goto LAB_ffffffff806a024e;
          }
          *(int *)(lVar2 + 0xdc8) = iVar6;
          iVar4 = ref_gbase_activate_mmhub_vm
                            (*(undefined8 *)(local_40 + 0xeda),*(undefined4 *)(lVar2 + 0xd0c60));
          if (iVar4 != 0) {
            uVar8 = 0x5a5;
            goto LAB_ffffffff8069feef;
          }
          local_40[0x13c5] = 1;
          *(undefined4 *)(lVar2 + 0xdc0) = 1;
          *(undefined8 *)(lVar2 + 0xdcc) = 0;
          *(undefined8 *)(lVar2 + 0xdd4) = 0;
          FUN_ffffffff809f4980(lVar2 + 0x1078,*(undefined4 *)(lVar2 + 0xdc8));
        }
        local_40[0xa16] = iVar1;
        goto LAB_ffffffff806a0769;
      }
      uVar8 = 0x55b;
      goto LAB_ffffffff806a058a;
    }
    if (param_2 != 0x80288314) goto LAB_ffffffff806a01cd;
    uVar5 = local_40[0xa08];
    if ((uVar5 & 0xfffffffe) != 2) {
      uVar8 = 0x5c2;
      goto LAB_ffffffff806a058a;
    }
    if ((uVar5 == 2) == (local_40[0xa18] == 0)) {
      uVar5 = FUN_ffffffff80a08520(lVar2,param_3);
      if (uVar5 != 0) goto LAB_ffffffff8069ffc6;
LAB_ffffffff806a0530:
      local_40[0xa08] = 3;
      uVar5 = 0;
    }
    else {
      printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,0x5c9);
      uVar8 = 0x5ca;
LAB_ffffffff806a0583:
      uVar5 = local_40[0xa18];
LAB_ffffffff806a058a:
      printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,uVar8,uVar5);
      uVar5 = 0x13ef;
    }
  }
LAB_ffffffff8069ffc6:
  FUN_ffffffff80874730(lVar2,"gpKmdIoctl",0x677);
  if ((uVar5 & 0xfffffffe) == 0x13ba) {
    printf("[%s@%04X%04d:%16llX]\n","SCECODECKMD",0xf0a7,0x67b,uVar5);
    printf("fatal error occurred. \n");
    maybe___rw_wunlock_hard();
    FUN_ffffffff80a017c0(0xffffffff806a0022,"SCECODECKMDPANIC",0xf0a7,0x67c);
    maybe_panic(0x14,"[%s@%04X%04d]\n","SCECODECKMDPANIC",0xf0a7,0x67c);
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
LAB_ffffffff8069fe5a:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar5;
}

