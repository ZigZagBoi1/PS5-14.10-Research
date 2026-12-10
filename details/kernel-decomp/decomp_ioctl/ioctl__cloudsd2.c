// ioctl__cloudsd2 @ ffffffff808ace30  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

int ioctl__cloudsd2(undefined8 param_1,undefined8 param_2,undefined8 *param_3,undefined8 param_4,
                   long param_5)

{
  uint uVar1;
  uint uVar2;
  long lVar3;
  code *pcVar4;
  long *plVar5;
  long lVar6;
  int iVar7;
  uint uVar8;
  ulong uVar9;
  undefined8 uVar10;
  char *pcVar11;
  char *pcVar12;
  int iVar13;
  undefined8 *in_GS_OFFSET;
  void *local_158;
  void *local_150;
  long *local_148;
  long local_140;
  undefined8 local_138;
  undefined4 local_130;
  uint local_12c;
  undefined8 local_128;
  undefined8 local_120;
  undefined8 local_118;
  undefined8 local_110;
  undefined8 local_108;
  undefined8 local_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 local_e8;
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  undefined8 local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_148 = (long *)0x0;
  iVar7 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
  if (iVar7 == 0) {
    printf("ERROR: %s(%d) not shell_core process\n","cloudsd_ioctl",0x313);
    iVar7 = 1;
    goto LAB_ffffffff808addce;
  }
  iVar7 = FUN_ffffffff806a4c60(&local_148);
  if (iVar7 != 0) {
    printf("ERROR: %s(%d) devfs_get_cdevpriv failed. %d\n","cloudsd_ioctl",0x319,iVar7);
    goto LAB_ffffffff808addce;
  }
  sx_xlock(local_148 + 1,0,0,0);
  plVar5 = local_148;
  switch(param_2) {
  case 0xc0304301:
    lVar3 = *local_148;
    local_140 = -1;
    local_c0 = 0;
    local_c8 = 0;
    local_d0 = 0;
    local_d8 = 0;
    local_e0 = 0;
    local_e8 = 0;
    local_f0 = 0;
    local_f8 = 0;
    local_100 = 0;
    local_108 = 0;
    local_110 = 0;
    local_118 = 0;
    local_120 = 0;
    local_128 = 0;
    if (((*(uint *)(param_3 + 2) & 0xfffffffe) == 2) ||
       ((iVar13 = -0x25, *(uint *)(param_3 + 2) == 4 &&
        (((iVar7 = FUN_ffffffff807eb7a0(), iVar7 != 0 ||
          (iVar7 = FUN_ffffffff807eb5d0(), iVar7 != 0)) ||
         (iVar7 = FUN_ffffffff807eb6b0(), iVar7 != 0)))))) {
      iVar13 = -0x25;
      if ((*(uint *)((long)param_3 + 0x14) < 2) && (*(uint *)(param_3 + 3) < 2)) {
        local_138 = 1;
        local_130 = *(undefined4 *)(param_3 + 2);
        local_128 = CONCAT44(local_128._4_4_,*(uint *)(param_3 + 3));
        local_12c = *(uint *)((long)param_3 + 0x14);
        memcpy((long)&local_128 + 4,param_3,0x10);
        sx_xlock(lVar3 + 8,0,0,0);
        iVar13 = sceSblServiceSpawn("80021010",0,0,0,0,1,&local_140);
        if (iVar13 == 0) {
          iVar7 = sceSblServiceMailbox(local_140,&local_138);
          if (iVar7 == 0 && local_138._4_4_ == 0) {
            *(undefined4 *)(plVar5 + 5) = *(undefined4 *)(param_3 + 2);
            *(undefined4 *)((long)plVar5 + 0x74) = 0x20;
            *(undefined4 *)(plVar5 + 8) = 0x80;
            *(uint *)((long)plVar5 + 0x2c) = (*(int *)(param_3 + 2) != 2 | 2) << 7;
            memcpy((long)plVar5 + 0x54,&local_130,0x20);
            memcpy(plVar5 + 6,&local_110,0x10);
            iVar13 = 0;
          }
          else {
            iVar13 = local_138._4_4_;
            if (iVar7 != 0) {
              iVar13 = iVar7;
            }
          }
        }
        lVar6 = local_140;
        if (local_140 != -1) {
          local_40 = 0;
          local_48 = 0;
          local_50 = 0;
          local_58 = 0;
          local_60 = 0;
          local_68 = 0;
          local_70 = 0;
          local_78 = 0;
          local_80 = 0;
          local_88 = 0;
          local_90 = 0;
          local_98 = 0;
          local_a0 = 0;
          local_a8 = 0;
          local_b0 = 0;
          local_b8 = 0xffff;
          iVar7 = sceSblServiceMailbox(local_140,&local_b8);
          if (iVar7 == 0 && local_b8._4_4_ == 0) {
            sceSblServiceWaitForExit(lVar6);
          }
        }
        sx_xunlock(lVar3 + 8,0,0);
      }
    }
    break;
  case 0xc0304302:
    local_148[5] = 0;
    *(undefined4 *)((long)local_148 + 0x74) = 0;
    *(undefined4 *)(local_148 + 8) = 0;
    *(undefined1 *)((long)local_148 + 0x54) = 0;
    *(undefined1 *)((long)local_148 + 0x55) = 0;
    *(undefined1 *)((long)local_148 + 0x56) = 0;
    *(undefined1 *)((long)local_148 + 0x57) = 0;
    *(undefined1 *)(local_148 + 0xb) = 0;
    *(undefined1 *)((long)local_148 + 0x59) = 0;
    *(undefined1 *)((long)local_148 + 0x5a) = 0;
    *(undefined1 *)((long)local_148 + 0x5b) = 0;
    *(undefined1 *)((long)local_148 + 0x5c) = 0;
    *(undefined1 *)((long)local_148 + 0x5d) = 0;
    *(undefined1 *)((long)local_148 + 0x5e) = 0;
    *(undefined1 *)((long)local_148 + 0x5f) = 0;
    *(undefined1 *)(local_148 + 0xc) = 0;
    *(undefined1 *)((long)local_148 + 0x61) = 0;
    *(undefined1 *)((long)local_148 + 0x62) = 0;
    *(undefined1 *)((long)local_148 + 99) = 0;
    *(undefined1 *)((long)local_148 + 100) = 0;
    *(undefined1 *)((long)local_148 + 0x65) = 0;
    *(undefined1 *)((long)local_148 + 0x66) = 0;
    *(undefined1 *)((long)local_148 + 0x67) = 0;
    *(undefined1 *)(local_148 + 0xd) = 0;
    *(undefined1 *)((long)local_148 + 0x69) = 0;
    *(undefined1 *)((long)local_148 + 0x6a) = 0;
    *(undefined1 *)((long)local_148 + 0x6b) = 0;
    *(undefined1 *)((long)local_148 + 0x6c) = 0;
    *(undefined1 *)((long)local_148 + 0x6d) = 0;
    *(undefined1 *)((long)local_148 + 0x6e) = 0;
    *(undefined1 *)((long)local_148 + 0x6f) = 0;
    *(undefined1 *)(local_148 + 0xe) = 0;
    *(undefined1 *)((long)local_148 + 0x71) = 0;
    *(undefined1 *)((long)local_148 + 0x72) = 0;
    *(undefined1 *)((long)local_148 + 0x73) = 0;
    *(undefined1 *)(local_148 + 6) = 0;
    *(undefined1 *)((long)local_148 + 0x31) = 0;
    *(undefined1 *)((long)local_148 + 0x32) = 0;
    *(undefined1 *)((long)local_148 + 0x33) = 0;
    *(undefined1 *)((long)local_148 + 0x34) = 0;
    *(undefined1 *)((long)local_148 + 0x35) = 0;
    *(undefined1 *)((long)local_148 + 0x36) = 0;
    *(undefined1 *)((long)local_148 + 0x37) = 0;
    *(undefined1 *)(local_148 + 7) = 0;
    *(undefined1 *)((long)local_148 + 0x39) = 0;
    *(undefined1 *)((long)local_148 + 0x3a) = 0;
    *(undefined1 *)((long)local_148 + 0x3b) = 0;
    *(undefined1 *)((long)local_148 + 0x3c) = 0;
    *(undefined1 *)((long)local_148 + 0x3d) = 0;
    *(undefined1 *)((long)local_148 + 0x3e) = 0;
    *(undefined1 *)((long)local_148 + 0x3f) = 0;
    goto LAB_ffffffff808ad682;
  case 0xc0304303:
    lVar3 = *local_148;
    uVar2 = *(uint *)(param_3 + 1);
    uVar1 = *(uint *)(param_3 + 3);
    uVar9 = (ulong)uVar1;
    local_140 = -1;
    local_c0 = 0;
    local_c8 = 0;
    local_d0 = 0;
    local_d8 = 0;
    local_e0 = 0;
    local_e8 = 0;
    local_f0 = 0;
    local_f8 = 0;
    local_100 = 0;
    local_108 = 0;
    local_110 = 0;
    local_118 = 0;
    local_120 = 0;
    local_128 = 0;
    if ((int)local_148[5] - 2U < 2) {
LAB_ffffffff808ad315:
      if (0x400 < uVar1) {
        pcVar12 = "ERROR: %s(%d) invalid hdr_len %zu\n";
        pcVar11 = "sign_hdr";
        uVar10 = 0xf3;
        goto LAB_ffffffff808adac6;
      }
      uVar8 = *(uint *)((long)plVar5 + 0x2c);
      if (uVar2 < uVar8) {
        pcVar12 = "ERROR: %s(%d) sig buffer size should be more than or equal to %u(%u)\n";
        pcVar11 = "sign_hdr";
        uVar10 = 0xf9;
        goto LAB_ffffffff808ad860;
      }
      local_158 = malloc(0x4000);
      local_150 = malloc(0x4000);
      uVar10 = param_3[2];
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar7 = copyin(uVar10,local_158,uVar9);
      if (iVar7 != 0) {
        printf("ERROR: %s(%d) copyin failed\n","sign_hdr",0x102);
        free(local_158);
        goto LAB_ffffffff808adaa0;
      }
      local_138 = 2;
      local_130 = (undefined4)plVar5[5];
      local_12c = uVar1;
      local_120 = pmap_kextract(local_158);
      local_118 = pmap_kextract(local_150);
      sx_xlock(lVar3 + 8,0,0,0);
      iVar13 = sceSblServiceSpawn("80021010",0,0,0,0,1,&local_140);
      if (iVar13 == 0) {
        iVar7 = sceSblServiceMailbox(local_140,&local_138);
        if (iVar7 == 0 && local_138._4_4_ == 0) {
          iVar13 = -0x26;
          if ((uint)local_128 <= uVar2) {
            iVar13 = 0;
          }
        }
        else {
          iVar13 = local_138._4_4_;
          if (iVar7 != 0) {
            iVar13 = iVar7;
          }
        }
      }
      lVar6 = local_140;
      if (local_140 != -1) {
        local_40 = 0;
        local_48 = 0;
        local_50 = 0;
        local_58 = 0;
        local_60 = 0;
        local_68 = 0;
        local_70 = 0;
        local_78 = 0;
        local_80 = 0;
        local_88 = 0;
        local_90 = 0;
        local_98 = 0;
        local_a0 = 0;
        local_a8 = 0;
        local_b0 = 0;
        local_b8 = 0xffff;
        iVar7 = sceSblServiceMailbox(local_140,&local_b8);
        if (iVar7 == 0 && local_b8._4_4_ == 0) {
          sceSblServiceWaitForExit(lVar6);
        }
      }
      sx_xunlock(lVar3 + 8,0,0);
      if (iVar13 == 0) {
        iVar7 = FUN_ffffffff808ae280(local_150,*param_3,local_128 & 0xffffffff);
        if (iVar7 == 0) {
          iVar13 = 0;
          *(uint *)(param_3 + 1) = (uint)local_128;
        }
        else {
          printf("ERROR: %s(%d) copyout failed\n","sign_hdr",0x135);
          iVar13 = -0xe;
        }
      }
LAB_ffffffff808ae0e0:
      free(local_158);
LAB_ffffffff808addae:
      free(local_150);
    }
    else if ((int)local_148[5] == 4) {
      iVar7 = FUN_ffffffff807eb7a0();
      if ((iVar7 != 0) || (iVar7 = FUN_ffffffff807ae560(), iVar7 != 0)) goto LAB_ffffffff808ad315;
LAB_ffffffff808adad8:
      iVar13 = -0x25;
    }
    else {
LAB_ffffffff808ad73d:
      pcVar11 = "is_allow_sign_enc_op";
      uVar10 = 0x274;
LAB_ffffffff808ad813:
      printf("ERROR: %s(%d) invalid signer id %#x\n",pcVar11,uVar10);
      iVar13 = -0x25;
    }
    break;
  case 0xc0304304:
    lVar3 = *local_148;
    uVar8 = *(uint *)(param_3 + 1);
    uVar9 = (ulong)uVar8;
    uVar2 = *(uint *)(param_3 + 3);
    local_138 = -1;
    local_40 = 0;
    local_48 = 0;
    local_50 = 0;
    local_58 = 0;
    local_60 = 0;
    local_68 = 0;
    local_70 = 0;
    local_78 = 0;
    local_80 = 0;
    local_88 = 0;
    local_90 = 0;
    local_98 = 0;
    local_a0 = 0;
    local_a8 = 0;
    if (1 < (int)local_148[5] - 2U) {
      if ((int)local_148[5] != 4) {
LAB_ffffffff808ad800:
        pcVar11 = "is_allow_verify_dec_op";
        uVar10 = 0x28a;
        goto LAB_ffffffff808ad813;
      }
      iVar7 = FUN_ffffffff807eb5d0();
      if ((iVar7 == 0) && (iVar7 = FUN_ffffffff807eb6b0(), iVar7 == 0)) goto LAB_ffffffff808adad8;
    }
    if (uVar2 < 0x401) {
      if (uVar8 == *(uint *)((long)plVar5 + 0x2c)) {
        local_158 = malloc(0x4000);
        local_150 = malloc(0x4000);
        uVar10 = param_3[2];
        copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
        iVar7 = copyin(uVar10,local_158,(ulong)uVar2);
        if (iVar7 == 0) {
          uVar10 = *param_3;
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          iVar7 = copyin(uVar10,local_150,uVar9);
          if (iVar7 == 0) {
            local_b8 = 3;
            local_b0 = CONCAT44(uVar2,(int)plVar5[5]);
            local_a8 = CONCAT44(local_a8._4_4_,uVar8);
            local_a0 = pmap_kextract(local_158);
            local_98 = pmap_kextract(local_150);
            sx_xlock(lVar3 + 8,0,0,0);
            iVar13 = sceSblServiceSpawn("80021010",0,0,0,0,1,&local_138);
            if (iVar13 == 0) {
              iVar13 = sceSblServiceMailbox(local_138,&local_b8);
              if (iVar13 == 0) {
                iVar13 = local_b8._4_4_;
              }
            }
            if (local_138 != -1) {
              FUN_ffffffff808ae190();
            }
            sx_xunlock(lVar3 + 8,0,0);
            goto LAB_ffffffff808ae0e0;
          }
        }
        printf("ERROR: %s(%d) copyin failed\n","verify_hdr",0x164);
        free(local_158);
        goto LAB_ffffffff808adaa0;
      }
      pcVar12 = "ERROR: %s(%d) invalid sig_len %zu\n";
      pcVar11 = "verify_hdr";
      uVar10 = 0x15b;
    }
    else {
      pcVar12 = "ERROR: %s(%d) invalid hdr_len %zu\n";
      pcVar11 = "verify_hdr";
      uVar10 = 0x156;
      uVar9 = (ulong)uVar2;
    }
    goto LAB_ffffffff808adac6;
  case 0xc0304305:
    uVar8 = *(uint *)(param_3 + 2);
    uVar9 = (ulong)uVar8;
    if (1 < (int)local_148[5] - 2U) {
      if ((int)local_148[5] != 4) goto LAB_ffffffff808ad73d;
      iVar7 = FUN_ffffffff807eb7a0();
      if ((iVar7 == 0) && (iVar7 = FUN_ffffffff807ae560(), iVar7 == 0)) goto LAB_ffffffff808adad8;
    }
    if (0x8000 < uVar8 || (uVar8 & 0xf) != 0) {
      pcVar12 = "ERROR: %s(%d) invalid msg_len %zu\n";
      pcVar11 = "encrypt";
      uVar10 = 0x1a9;
      goto LAB_ffffffff808adac6;
    }
    local_150 = malloc(0x8000);
    uVar10 = param_3[1];
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar7 = copyin(uVar10,local_150,uVar9);
    if (iVar7 == 0) {
      uVar10 = *in_GS_OFFSET;
      FUN_ffffffff8093f830(uVar10,&DAT_ffffffff83b44688,0);
      iVar7 = FUN_ffffffff80e19f90
                        (local_150,local_150,uVar8,plVar5 + 6,(int)plVar5[8],(long)plVar5 + 0x44);
      FUN_ffffffff8093f970(uVar10,&DAT_ffffffff83b44688);
      iVar13 = -5;
      if (iVar7 == 0) {
        if (0xf < uVar8) {
          memcpy((long)plVar5 + 0x44,(long)local_150 + (uVar9 - 0x10),0x10);
        }
        uVar10 = *param_3;
        iVar13 = 0;
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar7 = copyout(local_150,uVar10,uVar9);
        if (iVar7 != 0) {
          pcVar12 = "ERROR: %s(%d) copyout failed\n";
          pcVar11 = "encrypt";
          uVar10 = 0x1cc;
          goto LAB_ffffffff808ad72b;
        }
      }
      goto LAB_ffffffff808addae;
    }
    pcVar11 = "encrypt";
    uVar10 = 0x1b1;
LAB_ffffffff808ad657:
    printf("ERROR: %s(%d) copyin failed\n",pcVar11,uVar10);
LAB_ffffffff808adaa0:
    free(local_150);
    iVar13 = -0xe;
    break;
  case 0xc0304306:
    uVar8 = *(uint *)(param_3 + 2);
    uVar9 = (ulong)uVar8;
    if (1 < (int)local_148[5] - 2U) {
      if ((int)local_148[5] != 4) goto LAB_ffffffff808ad800;
      iVar7 = FUN_ffffffff807eb5d0();
      if ((iVar7 == 0) && (iVar7 = FUN_ffffffff807eb6b0(), iVar7 == 0)) goto LAB_ffffffff808adad8;
    }
    if (uVar8 < 0x8001 && (uVar8 & 0xf) == 0) {
      local_150 = malloc(0x8000);
      uVar10 = *param_3;
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar7 = copyin(uVar10,local_150,uVar9);
      if (iVar7 != 0) {
        pcVar11 = "decrypt";
        uVar10 = 0x1ea;
        goto LAB_ffffffff808ad657;
      }
      local_b0 = 0;
      local_b8 = 0;
      if (0xf < uVar8) {
        memcpy(&local_b8,(long)local_150 + (uVar9 - 0x10),0x10);
      }
      uVar10 = *in_GS_OFFSET;
      FUN_ffffffff8093f830(uVar10,&DAT_ffffffff83b44688,0);
      iVar7 = FUN_ffffffff80e1a100
                        (local_150,local_150,uVar9,plVar5 + 6,(int)plVar5[8],(long)plVar5 + 0x44);
      FUN_ffffffff8093f970(uVar10,&DAT_ffffffff83b44688);
      if ((uVar8 < 0x10) || (iVar7 != 0)) {
        iVar13 = -5;
        if (iVar7 != 0) goto LAB_ffffffff808addae;
      }
      else {
        memcpy((long)plVar5 + 0x44,&local_b8,0x10);
      }
      uVar10 = param_3[1];
      iVar13 = 0;
      copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
      iVar7 = copyout(local_150,uVar10,uVar9);
      if (iVar7 != 0) {
        pcVar12 = "ERROR: %s(%d) copyout failed\n";
        pcVar11 = "decrypt";
        uVar10 = 0x20b;
        goto LAB_ffffffff808ad72b;
      }
      goto LAB_ffffffff808addae;
    }
    pcVar12 = "ERROR: %s(%d) invalid msg_len %zu\n";
    pcVar11 = "decrypt";
    uVar10 = 0x1e2;
LAB_ffffffff808adac6:
    printf(pcVar12,pcVar11,uVar10,uVar9);
    iVar13 = -0x16;
    break;
  case 0xc0304307:
    memcpy((long)local_148 + 0x44,(long)param_3 + 0x14,0x10);
LAB_ffffffff808ad682:
    iVar13 = 0;
    break;
  case 0xc0304308:
    uVar10 = *in_GS_OFFSET;
    FUN_ffffffff8093f830(uVar10,&DAT_ffffffff83b44688,0);
    iVar7 = FUN_ffffffff80b1bf60(plVar5 + 0xf,(long)plVar5 + 0x54,0x20);
    FUN_ffffffff8093f970(uVar10,&DAT_ffffffff83b44688);
    iVar13 = (uint)(iVar7 == 0) * 5 + -5;
    break;
  case 0xc0304309:
    uVar8 = *(uint *)(param_3 + 3);
    iVar13 = -0x16;
    if (uVar8 < 0x8001) {
      local_150 = malloc(0x8000);
      uVar10 = param_3[2];
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar7 = copyin(uVar10,local_150,uVar8);
      if (iVar7 == 0) {
        uVar10 = *in_GS_OFFSET;
        FUN_ffffffff8093f830(uVar10,&DAT_ffffffff83b44688,0);
        iVar7 = FUN_ffffffff80b1c060(plVar5 + 0xf,local_150,uVar8);
        FUN_ffffffff8093f970(uVar10,&DAT_ffffffff83b44688);
        iVar13 = (uint)(iVar7 == 0) * 5 + -5;
        goto LAB_ffffffff808addae;
      }
      pcVar12 = "ERROR: %s(%d) copyin failed\n";
      pcVar11 = "hash_update";
      uVar10 = 0x233;
LAB_ffffffff808ad72b:
      printf(pcVar12,pcVar11,uVar10);
      iVar13 = -0xe;
      goto LAB_ffffffff808addae;
    }
    break;
  case 0xc030430a:
    local_a0 = 0;
    local_a8 = 0;
    local_b0 = 0;
    local_b8 = 0;
    if (*(uint *)(param_3 + 1) < 0x20) {
      pcVar12 = "ERROR: %s(%d) dig buffer size should be more than or equal to %u(%u)\n";
      pcVar11 = "hash_final";
      uVar10 = 0x24e;
      uVar8 = 0x20;
LAB_ffffffff808ad860:
      printf(pcVar12,pcVar11,uVar10,uVar8);
      iVar13 = -0x16;
    }
    else {
      uVar10 = *in_GS_OFFSET;
      FUN_ffffffff8093f830(uVar10,&DAT_ffffffff83b44688,0);
      iVar7 = FUN_ffffffff80b1c070(&local_b8,plVar5 + 0xf);
      FUN_ffffffff8093f970(uVar10,&DAT_ffffffff83b44688);
      iVar13 = -5;
      if (iVar7 == 0) {
        uVar10 = *param_3;
        iVar13 = 0;
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar7 = copyout(&local_b8,uVar10,0x20);
        if (iVar7 == 0) {
          *(undefined4 *)(param_3 + 1) = 0x20;
        }
        else {
          printf("ERROR: %s(%d) copyout failed\n","hash_final",0x25b);
          iVar13 = -0xe;
        }
      }
    }
    break;
  default:
    sx_xunlock(local_148 + 1,0,0);
    iVar7 = -3;
    goto LAB_ffffffff808addce;
  }
  iVar7 = 0;
  sx_xunlock(local_148 + 1,0,0);
  *(int *)(param_3 + 5) = iVar13;
LAB_ffffffff808addce:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar7;
}

