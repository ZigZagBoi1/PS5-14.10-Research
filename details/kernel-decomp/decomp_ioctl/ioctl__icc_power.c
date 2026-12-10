// ioctl__icc_power @ ffffffff80a2b940  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: cdevsw */

ulong ioctl__icc_power(undefined8 param_1,long param_2,byte *param_3,undefined8 param_4,long param_5
                      )

{
  code *pcVar1;
  int iVar2;
  ulong uVar3;
  ulong uVar4;
  byte bVar5;
  undefined1 local_820;
  undefined1 local_81f;
  undefined2 local_81e;
  undefined2 local_818;
  byte local_814;
  undefined1 uStack_813;
  undefined2 uStack_812;
  byte bStack_810;
  byte bStack_80f;
  byte bStack_80e;
  byte bStack_80d;
  byte bStack_80c;
  byte bStack_80b;
  byte local_80a;
  byte local_809;
  byte local_808;
  long local_30;
  
  local_30 = __stack_chk_guard;
  uVar3 = 0x19;
  if (param_2 < 0x8001990d) {
    if (0x40019906 < param_2) {
      if (param_2 == 0x40019907) {
        *param_3 = DAT_ffffffff83cb0611;
        uVar3 = 0;
      }
      else if (param_2 == 0x4004990b) {
        *(undefined4 *)param_3 = DAT_ffffffff837c81dc;
        uVar3 = 0;
      }
      else if (param_2 == 0x80019909) {
        bVar5 = *param_3;
        bzero(&local_820,0x7f0);
        local_81f = 4;
        local_81e = 4;
        local_818 = 0x20;
        local_814 = bVar5;
        FUN_ffffffff80c52440(&local_820,&local_820);
        uVar3 = 0;
      }
      goto switchD_ffffffff80a2b99b_caseD_20009907;
    }
    switch(param_2) {
    case 0x20009906:
      FUN_ffffffff80a2ab20(1);
      uVar3 = 0;
      break;
    case 0x20009908:
      iVar2 = FUN_ffffffff80811fe0(*(undefined8 *)(param_5 + 0x140));
      if (iVar2 == 0) {
        uVar3 = 1;
      }
      else {
        DAT_ffffffff83cb0610 = 1;
        uVar3 = 0;
      }
      break;
    case 0x2000990a:
      DAT_ffffffff837c81dc = 0;
      uVar3 = 0;
      break;
    case 0x2000990c:
      bzero(&local_820,0x7f0);
      local_81e = 0xb;
      local_814 = 1;
      uStack_813 = 1;
LAB_ffffffff80a2bf55:
      local_818 = 0x20;
      local_81f = 4;
      uVar3 = FUN_ffffffff80c52440(&local_820,&local_820);
    }
  }
  else {
    if (param_2 < 0xc00c9904) {
      if (param_2 == 0x8001990d) {
        bVar5 = *param_3;
        if (bVar5 != 0xf0) {
          if (bVar5 == 0x70) {
            bVar5 = (byte)_DAT_ffffffff83cb0600;
          }
          else {
            _DAT_ffffffff83cb0600 = (uint)bVar5;
          }
        }
        bzero(&local_820,0x7f0);
        local_81e = 0xd;
        local_814 = bVar5;
        goto LAB_ffffffff80a2bf55;
      }
      if (param_2 == 0xc0019901) {
        uVar3 = 0x16;
        if ((param_3 != (byte *)0x0) && (bVar5 = *param_3, (byte)(bVar5 + 0x40) < 0x50)) {
          if (bVar5 < 2) {
            FUN_ffffffff808e6480(bVar5);
            FUN_ffffffff80a2ad50(bVar5);
          }
          bzero(&local_820,0x7f0);
          local_81f = 4;
          local_81e = 8;
          local_818 = 0x20;
          local_814 = bVar5;
          uVar3 = FUN_ffffffff80c52440(&local_820,&local_820);
          pcVar1 = DAT_ffffffff83cb05c0;
          uVar4 = uVar3 & 0xffffffff;
          if (DAT_ffffffff83cb05c0 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05c0) >> 3 |
                    -(long)DAT_ffffffff83cb05c0 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05c0);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
          pcVar1 = DAT_ffffffff83cb05c8;
          if (DAT_ffffffff83cb05c8 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05c8) >> 3 |
                    -(long)DAT_ffffffff83cb05c8 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05c8);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
          pcVar1 = DAT_ffffffff83cb05d0;
          if (DAT_ffffffff83cb05d0 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05d0) >> 3 |
                    -(long)DAT_ffffffff83cb05d0 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05d0);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
          pcVar1 = DAT_ffffffff83cb05d8;
          if (DAT_ffffffff83cb05d8 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05d8) >> 3 |
                    -(long)DAT_ffffffff83cb05d8 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05d8);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
          pcVar1 = DAT_ffffffff83cb05e0;
          if (DAT_ffffffff83cb05e0 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05e0) >> 3 |
                    -(long)DAT_ffffffff83cb05e0 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05e0);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
          pcVar1 = DAT_ffffffff83cb05e8;
          if (DAT_ffffffff83cb05e8 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05e8) >> 3 |
                    -(long)DAT_ffffffff83cb05e8 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05e8);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
          pcVar1 = DAT_ffffffff83cb05f0;
          if (DAT_ffffffff83cb05f0 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05f0) >> 3 |
                    -(long)DAT_ffffffff83cb05f0 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05f0);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
          pcVar1 = DAT_ffffffff83cb05f8;
          if (DAT_ffffffff83cb05f8 != (code *)0x0) {
            if (3 < ((ulong)((long)&LAB_ffffffff804775c8 + -(long)DAT_ffffffff83cb05f8) >> 3 |
                    -(long)DAT_ffffffff83cb05f8 << 0x3d)) {
              acl_free(&DAT_ffffffff827806d0,DAT_ffffffff83cb05f8);
            }
            (*pcVar1)(bVar5);
            uVar3 = uVar4;
          }
        }
        goto switchD_ffffffff80a2b99b_caseD_20009907;
      }
      if (param_2 != 0xc0099902) goto switchD_ffffffff80a2b99b_caseD_20009907;
      if (param_3 != (byte *)0x0) {
        bzero(&local_820,0x7f0);
        local_81f = 4;
        local_81e = 0;
        local_818 = 0x20;
        uVar3 = FUN_ffffffff80c52440(&local_820,&local_820);
        if ((int)uVar3 == 0) {
          *param_3 = bStack_810;
          param_3[1] = bStack_80f;
          param_3[2] = bStack_80e;
          param_3[3] = bStack_80d;
          param_3[4] = bStack_80c;
          param_3[5] = bStack_80b;
          param_3[6] = local_80a;
          param_3[7] = local_809;
          param_3[8] = local_808;
        }
        goto switchD_ffffffff80a2b99b_caseD_20009907;
      }
    }
    else if (param_2 == 0xc00c9904) {
      if (param_3 != (byte *)0x0) {
        bVar5 = *param_3;
        bzero(&local_820,0x7f0);
        local_81f = 4;
        local_81e = 9;
        local_818 = 0x20;
        local_814 = bVar5;
        uVar3 = FUN_ffffffff80c52440(&local_820,&local_820);
        if ((int)uVar3 == 0) {
          *(uint *)(param_3 + 4) = CONCAT13(bStack_80f,CONCAT12(bStack_810,uStack_812));
          *(uint *)(param_3 + 8) =
               CONCAT13(bStack_80b,CONCAT12(bStack_80c,CONCAT11(bStack_80d,bStack_80e)));
        }
        goto switchD_ffffffff80a2b99b_caseD_20009907;
      }
    }
    else if (param_2 == 0xc0109905) {
      if (param_3 != (byte *)0x0) {
        bVar5 = *param_3;
        bzero(&local_820,0x7f0);
        local_81f = 4;
        local_81e = 10;
        local_818 = 0x20;
        local_814 = bVar5;
        uVar3 = FUN_ffffffff80c52440(&local_820,&local_820);
        if ((int)uVar3 == 0) {
          *(ulong *)(param_3 + 8) =
               CONCAT17(bStack_80b,
                        CONCAT16(bStack_80c,
                                 CONCAT15(bStack_80d,
                                          CONCAT14(bStack_80e,
                                                   CONCAT13(bStack_80f,
                                                            CONCAT12(bStack_810,uStack_812))))));
        }
        goto switchD_ffffffff80a2b99b_caseD_20009907;
      }
    }
    else {
      if (param_2 != 0xc1009903) goto switchD_ffffffff80a2b99b_caseD_20009907;
      if (param_3 != (byte *)0x0) {
        bzero(&local_820,0x7f0);
        local_81f = 4;
        local_81e = 7;
        local_818 = 0x20;
        local_814 = 0;
        uStack_813 = 0;
        uStack_812 = 0x100;
        uVar3 = FUN_ffffffff80c52440(&local_820,&local_820);
        if ((int)uVar3 == 0) {
          uVar3 = uVar3 & 0xffffffff;
          memcpy(param_3,&uStack_812,0x100);
        }
        goto switchD_ffffffff80a2b99b_caseD_20009907;
      }
    }
    uVar3 = 0x16;
  }
switchD_ffffffff80a2b99b_caseD_20009907:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

