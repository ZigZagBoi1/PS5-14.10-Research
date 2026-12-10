// ioctl__pfsmgr @ ffffffff80490fb0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | source: sys/internal/modules/sbl/pfsmgr/pfsmgr.c */

undefined8
ioctl__pfsmgr(undefined8 param_1,long param_2,long param_3,undefined8 param_4,long param_5)

{
  undefined2 uVar1;
  code *pcVar2;
  undefined **ppuVar3;
  undefined4 uVar4;
  int iVar5;
  int iVar6;
  undefined8 uVar7;
  char *pcVar8;
  long lVar9;
  long *in_GS_OFFSET;
  long local_680;
  undefined4 local_674;
  undefined1 local_670 [32];
  undefined8 local_650;
  undefined **local_5c8;
  long local_5c0;
  undefined8 local_5b8;
  undefined8 local_5b0;
  undefined8 local_5a8;
  void *local_5a0;
  undefined8 local_598;
  undefined8 local_590;
  long local_588;
  undefined8 local_580;
  undefined8 local_578;
  undefined8 local_570;
  undefined8 local_568;
  undefined8 local_560;
  undefined8 local_558;
  undefined8 local_550;
  undefined8 local_548;
  undefined8 local_540;
  undefined8 local_538;
  undefined8 local_530;
  undefined8 local_528;
  undefined8 local_520;
  undefined8 local_518;
  undefined8 local_510;
  undefined8 local_508;
  undefined8 local_500;
  undefined8 local_4f8;
  undefined8 local_4f0;
  undefined8 local_4e8;
  undefined8 local_4e0;
  undefined8 local_4d8;
  undefined8 local_4d0;
  undefined8 local_4c8;
  undefined8 local_4c0;
  undefined8 local_4b8;
  undefined8 local_4b0;
  undefined **local_120;
  long local_118;
  undefined4 local_110;
  long local_c0;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar7 = 0xfffffffd;
  if (param_2 < 0xc0a84b01) {
    if (param_2 < 0xc0845302) {
      if ((param_2 != 0x40845301) && (param_2 != 0x40845303)) {
        if (param_2 != 0x44045006) goto LAB_ffffffff80491a3c;
        goto LAB_ffffffff80491282;
      }
    }
    else if ((3 < param_2 - 0xc0845302U) || (param_2 - 0xc0845302U == 1)) goto LAB_ffffffff80491a3c;
    iVar5 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
    if ((iVar5 == 0) && (iVar5 = FUN_ffffffff808116e0(*(undefined8 *)(param_5 + 0x140)), iVar5 == 0)
       ) {
      *(undefined4 *)(param_3 + 0x80) = 0x800f0401;
      goto LAB_ffffffff80491a3a;
    }
    local_120 = (undefined **)0xffffffffffffffff;
    sx_xlock(&DAT_ffffffff82f81250,0,0,0);
    iVar5 = FUN_ffffffff80c800a0(&local_120);
    ppuVar3 = local_120;
    if (iVar5 != 0) goto LAB_ffffffff804910fe;
    iVar5 = -0x7ff0fbdb;
    lVar9 = param_3;
    if (param_2 < 0xc0845302) {
      if (param_2 == 0x40845301) {
        bzero(&local_528,0x80);
        local_528 = 0x20;
        iVar6 = sceSblServiceMailbox(ppuVar3,&local_528,&local_528);
        if (iVar6 == 0 && local_528._4_4_ == 0) {
LAB_ffffffff8049182c:
          uVar7 = 0x60;
          goto LAB_ffffffff8049183b;
        }
        iVar5 = local_528._4_4_;
        if (iVar6 != 0) {
          iVar5 = iVar6;
        }
        if (iVar5 != 0) {
          pcVar8 = "ERROR: %s(%d) generateSealedKeyObs ret=0x%08x\n";
          uVar7 = 0x52f;
          goto LAB_ffffffff80491aba;
        }
      }
      else {
        if (param_2 != 0x40845303) goto LAB_ffffffff804910fe;
        bzero(&local_528,0x80);
        local_528 = 0x21;
        iVar6 = sceSblServiceMailbox(ppuVar3,&local_528,&local_528);
        if (iVar6 == 0 && local_528._4_4_ == 0) goto LAB_ffffffff8049182c;
        iVar5 = local_528._4_4_;
        if (iVar6 != 0) {
          iVar5 = iVar6;
        }
        if (iVar5 != 0) {
          pcVar8 = "ERROR: %s(%d) generateSealedKey ret=0x%08x\n";
          uVar7 = 0x53b;
          goto LAB_ffffffff80491aba;
        }
      }
LAB_ffffffff80491ac9:
      iVar5 = 0;
    }
    else if (param_2 == 0xc0845302) {
      bzero(&local_528,0x80);
      local_528 = 0x22;
      memcpy(&local_520,param_3,0x60);
      iVar6 = sceSblServiceMailbox(ppuVar3,&local_528,&local_528);
      if (iVar6 != 0 || local_528._4_4_ != 0) {
        iVar5 = local_528._4_4_;
        if (iVar6 != 0) {
          iVar5 = iVar6;
        }
        if (iVar5 != 0) {
          pcVar8 = "ERROR: %s(%d) decryptSealedKey ret=0x%08x\n";
          uVar7 = 0x535;
          goto LAB_ffffffff80491aba;
        }
        goto LAB_ffffffff80491ac9;
      }
      lVar9 = param_3 + 0x60;
      uVar7 = 0x20;
LAB_ffffffff804917e1:
LAB_ffffffff8049183b:
      memcpy(lVar9,&local_520,uVar7);
      iVar5 = 0;
    }
    else {
      if (param_2 == 0xc0845304) {
        bzero(&local_528,0x80);
        local_528 = 0x24;
        memcpy(&local_520,param_3,0x60);
        iVar6 = sceSblServiceMailbox(ppuVar3,&local_528,&local_528);
        if (iVar6 == 0 && local_528._4_4_ == 0) {
          uVar7 = 0x60;
          goto LAB_ffffffff804917e1;
        }
        iVar5 = local_528._4_4_;
        if (iVar6 != 0) {
          iVar5 = iVar6;
        }
        if (iVar5 != 0) {
          pcVar8 = "ERROR: %s(%d) updateSealedKey ret=0x%08x\n";
          uVar7 = 0x541;
          goto LAB_ffffffff80491aba;
        }
        goto LAB_ffffffff80491ac9;
      }
      if (param_2 == 0xc0845305) {
        bzero(&local_528,0x80);
        local_528 = 0x23;
        memcpy(&local_520,param_3,0x60);
        iVar5 = sceSblServiceMailbox(ppuVar3,&local_528,&local_528);
        if (iVar5 == 0) {
          iVar5 = local_528._4_4_;
        }
        if (iVar5 == 0) goto LAB_ffffffff80491ac9;
        pcVar8 = "ERROR: %s(%d) verifySealedKey ret=0x%08x\n";
        uVar7 = 0x547;
LAB_ffffffff80491aba:
        printf(pcVar8,"sealedkeyIoctl",uVar7,iVar5);
      }
    }
LAB_ffffffff804910fe:
    if (local_120 != (undefined **)0xffffffffffffffff) {
      unloadPfsmgrSecureModule();
    }
    sx_xunlock(&DAT_ffffffff82f81250,0,0);
    *(int *)(param_3 + 0x80) = iVar5;
  }
  else if (param_2 < 0xc4045005) {
    if (param_2 - 0xc1185001U < 3) {
      sx_xlock(&DAT_ffffffff82f81250,0,0,0);
      uVar4 = FUN_ffffffff808b77f0(param_2,param_3,param_5,DAT_ffffffff82f81270,0x20000);
      *(undefined4 *)(param_3 + 0x110) = uVar4;
      sx_xunlock(&DAT_ffffffff82f81250,0,0);
    }
    else {
      if (1 < param_2 - 0xc0a84b01U) goto LAB_ffffffff80491a3c;
      iVar5 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
      if (iVar5 == 0) {
        iVar5 = -0x7ff0fbff;
      }
      else {
        local_120 = (undefined **)0xffffffffffffffff;
        sx_xlock(&DAT_ffffffff82f81250,0,0,0);
        iVar5 = FUN_ffffffff80c800a0(&local_120);
        ppuVar3 = local_120;
        if (iVar5 == 0) {
          if (param_2 == 0xc0a84b01) {
            uVar1 = *(undefined2 *)(param_3 + 0xa0);
            bzero(&local_528,0x80);
            bzero(DAT_ffffffff82f81270,0x20000);
            memcpy(DAT_ffffffff82f81270,param_3,0x60);
            local_528 = 0x30;
            local_520 = pmap_kextract(DAT_ffffffff82f81270);
            local_518 = CONCAT62(local_518._2_6_,uVar1);
            iVar5 = sceSblServiceMailbox(ppuVar3,&local_528,&local_528);
            if (iVar5 == 0) {
              iVar5 = local_528._4_4_;
            }
            if (iVar5 == 0) {
LAB_ffffffff804918fe:
              iVar5 = 0;
              goto LAB_ffffffff80491901;
            }
            pcVar8 = "ERROR: %s(%d) checkKeystone ret=0x%08x\n";
            uVar7 = 0x60f;
          }
          else {
            bzero(&local_528,0x80);
            bzero(DAT_ffffffff82f81270,0x20000);
            memcpy(DAT_ffffffff82f81270,param_3,0x60);
            local_528 = 0x31;
            local_520 = pmap_kextract(DAT_ffffffff82f81270);
            memcpy(&local_518,param_3 + 0x60,0x40);
            iVar5 = sceSblServiceMailbox(ppuVar3,&local_528,&local_528);
            if (iVar5 == 0) {
              iVar5 = local_528._4_4_;
            }
            if (iVar5 == 0) goto LAB_ffffffff804918fe;
            pcVar8 = "ERROR: %s(%d) verifyKeystone ret=0x%08x\n";
            uVar7 = 0x615;
          }
          printf(pcVar8,"keystoneIoctl",uVar7,iVar5);
        }
LAB_ffffffff80491901:
        *(int *)(param_3 + 0xa4) = iVar5;
        if (local_120 != (undefined **)0xffffffffffffffff) {
          unloadPfsmgrSecureModule();
        }
        sx_xunlock(&DAT_ffffffff82f81250,0,0);
      }
      *(int *)(param_3 + 0xa4) = iVar5;
    }
  }
  else if (param_2 == 0xc4045005) {
LAB_ffffffff80491282:
    iVar5 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
    if (iVar5 == 0) {
      *(undefined4 *)(param_3 + 0xa4) = 0x800f0401;
      iVar5 = -1;
    }
    else {
      if (param_2 == 0x44045006) {
        local_120 = (undefined **)0xffffffffffffffff;
        sx_xlock(&DAT_ffffffff82f81250,0,0,0);
        iVar6 = FUN_ffffffff80c800a0(&local_120);
        ppuVar3 = local_120;
        if (iVar6 == 0) {
          local_4b0 = 0;
          local_4b8 = 0;
          local_4c0 = 0;
          local_4c8 = 0;
          local_4d0 = 0;
          local_4d8 = 0;
          local_4e0 = 0;
          local_4e8 = 0;
          local_4f0 = 0;
          local_4f8 = 0;
          local_500 = 0;
          local_508 = 0;
          local_510 = 0;
          local_518 = 0;
          local_520 = 0;
          local_528 = 0x61;
          memcpy(&local_520,&DAT_ffffffff82f94010,0x24);
          iVar6 = sceSblServiceMailbox(ppuVar3,&local_528);
          if (iVar6 == 0) {
            iVar6 = local_528._4_4_;
          }
        }
        if (local_120 != (undefined **)0xffffffffffffffff) {
          unloadPfsmgrSecureModule();
        }
        iVar5 = 0;
        sx_xunlock(&DAT_ffffffff82f81250,0,0);
        if (iVar6 == 0) goto LAB_ffffffff80491a33;
        pcVar8 = "ERROR: %s(%d) unregisterAccesskey failed. %d\n";
        uVar7 = 0x708;
        iVar5 = iVar6;
      }
      else {
        iVar5 = -0x25;
        if (param_2 != 0xc4045005) goto LAB_ffffffff80491a33;
        local_680 = -1;
        FUN_ffffffff806a4090(&local_528,0,0x400);
        local_530 = 0;
        local_538 = 0;
        local_540 = 0;
        local_548 = 0;
        local_550 = 0;
        local_558 = 0;
        local_560 = 0;
        local_568 = 0;
        local_570 = 0;
        local_578 = 0;
        local_580 = 0;
        local_588 = 0;
        local_590 = 0;
        local_598 = 0;
        local_5a0 = (void *)0x0;
        local_5a8 = 0;
        strncpy(&local_528,param_3,0x3ff);
        lVar9 = *in_GS_OFFSET;
        FUN_ffffffff806a4090(&local_120,0,0xe8);
        FUN_ffffffff806a4090(local_670,0,0xa8);
        local_674 = 1;
        NDINIT_ALL(&local_120,0,0x40,1,&local_528,0xffffff9c,0,0,lVar9);
        iVar5 = vn_open(&local_120,&local_674,0,0);
        if (iVar5 == 0) {
          NDFREE(&local_120,0xffffffdf);
          local_5b0 = *(undefined8 *)(lVar9 + 0x140);
          local_5b8 = local_670;
          local_5c8 = &PTR_s_vop_getattr_ffffffff81d1b3f8;
          local_5c0 = local_c0;
          iVar5 = VOP_GETATTR_APV(*(undefined8 *)(local_c0 + 8),&local_5c8);
          if (iVar5 != 0) {
            local_5c8 = &PTR_s_vop_unlock_ffffffff81d1d448;
            local_5c0 = local_c0;
            local_5b8 = (undefined1 *)((ulong)local_5b8._4_4_ << 0x20);
            VOP_UNLOCK_APV(*(undefined8 *)(local_c0 + 8),&local_5c8);
            vn_close(local_c0,local_674,*(undefined8 *)(lVar9 + 0x140),lVar9);
            iVar6 = -0x7ff0fbfb;
            goto LAB_ffffffff804919ef;
          }
          local_5c8 = &PTR_s_vop_unlock_ffffffff81d1d448;
          local_5c0 = local_c0;
          local_5b8 = (undefined1 *)((ulong)local_5b8._4_4_ << 0x20);
          VOP_UNLOCK_APV(*(undefined8 *)(local_c0 + 8),&local_5c8);
          _vn_lock(local_c0,0x200000,"W:/Build/J04018345/sys/internal/modules/sbl/pfsmgr/pfsmgr.c",
                   0x6d6);
          local_5a8 = 0x60;
          sx_xlock(&DAT_ffffffff82f81250,0,0,0);
          iVar6 = FUN_ffffffff80c800a0(&local_680);
          if (iVar6 == 0) {
            local_5a0 = DAT_ffffffff82f81270;
            local_598 = pmap_kextract();
            local_590 = 0x20000;
            local_588 = local_c0;
            local_580 = local_650;
            local_578 = CONCAT44(local_578._4_4_,0x10b);
            iVar5 = sceSblServiceMailbox(local_680,&local_5a8);
            if (iVar5 == 0 && local_5a8._4_4_ == 0) {
              memcpy(&DAT_ffffffff82f94010,&local_5a0,0x24);
              iVar6 = 0;
            }
            else {
              iVar6 = local_5a8._4_4_;
              if (iVar5 != 0) {
                iVar6 = iVar5;
              }
              printf("ERROR: %s(%d) ret %d\n","registerAccesskey",0x744,iVar6);
            }
          }
          if (local_680 != -1) {
            unloadPfsmgrSecureModule();
          }
          iVar5 = 0;
          sx_xunlock(&DAT_ffffffff82f81250,0,0);
          if (local_c0 != 0) {
            lVar9 = *in_GS_OFFSET;
            local_120 = &PTR_s_vop_unlock_ffffffff81d1d448;
            local_118 = local_c0;
            local_110 = 0;
            VOP_UNLOCK_APV(*(undefined8 *)(local_c0 + 8),&local_120);
            vn_close(local_c0,1,*(undefined8 *)(lVar9 + 0x140));
          }
          if (iVar6 == 0) goto LAB_ffffffff80491a33;
        }
        else {
          iVar6 = -2;
          if (iVar5 != 2) {
            iVar6 = -0x16;
          }
LAB_ffffffff804919ef:
          printf("ERROR: %s(%d) open_file(%s) failed. %d\n","registerAccesskey",0x722,&local_528,
                 iVar6);
        }
        pcVar8 = "ERROR: %s(%d) registerAccesskey failed. %d\n";
        uVar7 = 0x702;
        iVar5 = iVar6;
      }
      printf(pcVar8,"accesskeyIoctl",uVar7,iVar5);
    }
LAB_ffffffff80491a33:
    *(int *)(param_3 + 0x400) = iVar5;
  }
  else {
    if (param_2 != 0xc4085004) goto LAB_ffffffff80491a3c;
    uVar4 = FUN_ffffffff80e27e80(0xc4085004,param_3,param_5);
    *(undefined4 *)(param_3 + 0x404) = uVar4;
  }
LAB_ffffffff80491a3a:
  uVar7 = 0;
LAB_ffffffff80491a3c:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar7;
}

