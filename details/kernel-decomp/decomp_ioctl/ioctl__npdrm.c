// ioctl__npdrm @ ffffffff80b7f6c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__npdrm(undefined8 param_1,long param_2,ulong *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  ushort uVar2;
  long lVar3;
  byte bVar4;
  int iVar5;
  undefined4 uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  undefined *puVar12;
  ulong uVar13;
  undefined8 uVar14;
  undefined8 *in_GS_OFFSET;
  ulong local_d8 [4];
  undefined8 local_b8;
  ulong local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  ulong local_98;
  undefined8 local_90;
  undefined1 local_88 [80];
  long local_38;
  
  local_38 = __stack_chk_guard;
  iVar5 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
  if ((iVar5 == 0) &&
     (iVar5 = thunk_FUN_ffffffff80811820(*(undefined8 *)(param_5 + 0x140)), iVar5 == 0)) {
    uVar14 = 1;
    goto LAB_ffffffff80b8026d;
  }
  iVar5 = thunk_FUN_ffffffff80811820(*(undefined8 *)(param_5 + 0x140));
  if ((param_2 != 0xc0344e18) && (uVar14 = 1, iVar5 != 0)) goto LAB_ffffffff80b8026d;
  sx_xlock(&DAT_ffffffff83dd68a0,0,0,0);
  lVar3 = DAT_ffffffff82797500;
  uVar14 = 0xfffffffd;
  if (0xc0144e0f < param_2) {
    if (param_2 < 0xc0204e16) {
      if (param_2 < 0xc0184e0c) {
        if (param_2 == 0xc0144e10) {
          uVar6 = 0x800f0a32;
          if (DAT_ffffffff83ddc008 == '\x01') {
            local_90 = 0;
            local_98 = 0;
            local_a0 = 0;
            local_a8 = 0;
            local_b0 = 0xb46fad1d8278953f;
            local_b8 = 0x9b6d1e8dbff4996d;
            memcpy(&local_a8,&DAT_ffffffff83dd68d0,0x20);
            thunk_FUN_ffffffff80b1c190(local_d8,&local_b8,0x30);
            memcpy(param_3,local_d8,0x10);
            FUN_ffffffff80da73e0(&local_b8,0x30);
            FUN_ffffffff80da73e0(local_d8,0x20);
            uVar6 = 0;
          }
          *(undefined4 *)(param_3 + 2) = uVar6;
        }
        else {
          if (param_2 != 0xc0144e19) goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
          if (DAT_ffffffff83ddc008 == '\0') goto LAB_ffffffff80b7ffda;
          local_b0 = 0xb46fad1d8278953f;
          local_b8 = 0x9b6d1e8dbff4996d;
          iVar5 = FUN_ffffffff80da7500(&local_b8,0x10);
          if (iVar5 == 0) {
            memcpy(param_3,&local_b8,0x10);
            *(undefined4 *)(param_3 + 2) = 0;
          }
          else {
            bzero(param_3,0x10);
            *(int *)(param_3 + 2) = iVar5;
          }
        }
      }
      else if (param_2 == 0xc0184e0c) {
        if (DAT_ffffffff83ddc008 == '\0') {
LAB_ffffffff80b7ffda:
          *(undefined4 *)(param_3 + 2) = 0x800f0a32;
        }
        else {
          bzero(&local_b8,0x80);
          bzero(&DAT_ffffffff83de0000,0x4000);
          local_b8 = CONCAT62(local_b8._2_6_,4);
          local_b0 = pmap_kextract(&DAT_ffffffff83de0000);
          local_a8 = param_3[1];
          iVar5 = sceSblServiceMailbox(lVar3,&local_b8,&local_b8);
          if (iVar5 == 0 && local_b8._4_4_ == 0) {
            uVar13 = *param_3;
            if (uVar13 == 0) {
              iVar7 = 0;
            }
            else {
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              iVar5 = copyout(&DAT_ffffffff83de0000,uVar13,0x40);
              iVar7 = -0x7ff0f5f2;
              if (iVar5 == 0) {
                iVar7 = 0;
              }
            }
          }
          else {
            iVar7 = local_b8._4_4_;
            if (iVar5 != 0) {
              iVar7 = iVar5;
            }
          }
          FUN_ffffffff80da73e0(&local_b8,0x80);
          FUN_ffffffff80da73e0(&DAT_ffffffff83de0000,0x4000);
          *(int *)(param_3 + 2) = iVar7;
        }
      }
      else {
        if (param_2 != 0xc0204e0d) {
          if (param_2 == 0xc0204e0e) {
            uVar14 = 0;
            FUN_ffffffff80b80610(param_3,0);
          }
          goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
        }
        if (DAT_ffffffff83ddc008 == '\0') {
          *(undefined4 *)(param_3 + 3) = 0x800f0a32;
          goto LAB_ffffffff80b8025a;
        }
        bzero(&local_b8,0x80);
        bzero(&DAT_ffffffff83de0000,0x4000);
        uVar13 = param_3[1];
        copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
        iVar7 = copyin(uVar13,&DAT_ffffffff83de0000,0x400);
        iVar5 = -0x7ff0f5f2;
        if (iVar7 == 0) {
          uVar2 = CONCAT11((char)DAT_ffffffff83de0050,(char)((ushort)DAT_ffffffff83de0050 >> 8));
          if (uVar2 - 0x200 < 3) {
            puVar12 = &DAT_ffffffff81a56820;
LAB_ffffffff80b804a0:
            memcpy(&DAT_ffffffff83de04a8,puVar12,0x110);
          }
          else {
            if (uVar2 == 0x102) {
              puVar12 = &DAT_ffffffff81a56930;
              goto LAB_ffffffff80b804a0;
            }
            bzero(&DAT_ffffffff83de04a8,0x110);
          }
          local_b8 = CONCAT62(local_b8._2_6_,5);
          local_b0 = pmap_kextract(&DAT_ffffffff83de0000);
          uVar8 = (uint)((int)param_3[2] != 0);
          local_a8 = CONCAT44(local_a8._4_4_,uVar8);
          if (*(int *)((long)param_3 + 0x14) != 0) {
            local_a8 = CONCAT44(local_a8._4_4_,uVar8) | 2;
          }
          iVar5 = sceSblServiceMailbox(lVar3,&local_b8);
          if (iVar5 == 0) {
            iVar5 = local_b8._4_4_;
          }
        }
        uVar13 = *param_3;
        if (uVar13 != 0) {
          copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
          iVar7 = copyout(&DAT_ffffffff83de0400,uVar13,0xa8);
          if ((iVar7 != 0) && (iVar5 == 0)) {
            iVar5 = -0x7ff0f5f2;
          }
        }
        FUN_ffffffff80da73e0(&local_b8,0x80);
        FUN_ffffffff80da73e0(&DAT_ffffffff83de0000,0x4000);
        *(int *)(param_3 + 3) = iVar5;
      }
    }
    else if (param_2 < 0xc0344e18) {
      if (param_2 == 0xc0204e16) {
        FUN_ffffffff80b80610(param_3,1);
      }
      else {
        if (param_2 != 0xc0344e17) goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
        if (DAT_ffffffff83ddc008 == '\0') goto LAB_ffffffff80b7ffce;
        bzero(&local_b8,0x80);
        local_b8 = CONCAT62(local_b8._2_6_,8);
        strncpy(&local_b0,param_3,0x24);
        iVar5 = sceSblServiceMailbox(lVar3,&local_b8,&local_b8);
        if (iVar5 == 0 && local_b8._4_4_ == 0) {
          *(undefined1 *)((long)param_3 + 0x25) = 0;
          printf("[NPDRM] del %s\n",param_3);
          iVar7 = 0;
        }
        else {
          iVar7 = local_b8._4_4_;
          if (iVar5 != 0) {
            iVar7 = iVar5;
          }
        }
        *(int *)(param_3 + 6) = iVar7;
        FUN_ffffffff80da73e0(&local_b8,0x80);
      }
    }
    else if (param_2 == 0xc0344e18) {
      if ((int)param_3[1] == 2) {
        DAT_ffffffff83dd68f0 = 0;
        uVar14 = 0;
        iVar7 = FUN_ffffffff80da74a0(0);
        lVar3 = DAT_ffffffff82797500;
        bzero(&local_b8,0x80);
        local_b8 = CONCAT62(local_b8._2_6_,10);
        local_b0 = 0;
        iVar5 = sceSblServiceMailbox(lVar3,&local_b8,&local_b8);
        if (iVar5 == 0) {
          iVar5 = local_b8._4_4_;
        }
        FUN_ffffffff80da73e0(&local_b8,0x80);
        iVar11 = iVar7;
        if (-1 < iVar7) {
          iVar11 = iVar5;
        }
        if (-1 < iVar5) {
          iVar11 = iVar7;
        }
        *(int *)((long)param_3 + 0xc) = iVar11;
        goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
      }
      local_d8[0] = 0;
      uVar8 = FUN_ffffffff80706ca0(local_d8);
      if (-1 < (int)uVar8) {
        iVar5 = (int)param_3[1];
        uVar8 = 0x800f0a16;
        if (iVar5 == 1) {
          iVar5 = FUN_ffffffff80da73f0();
          if (iVar5 == 0) {
            uVar8 = 0x800f0a01;
          }
          else {
            uVar8 = 0x800f0a16;
            if (0xe1756b24d83fff < *param_3) {
              DAT_ffffffff83dd68f0 = (*param_3 / 1000000 - local_d8[0]) - 0xec6919900;
              uVar9 = FUN_ffffffff80da74a0();
              uVar13 = DAT_ffffffff83dd68f0;
              lVar3 = DAT_ffffffff82797500;
              bzero(&local_b8,0x80);
              local_b8 = CONCAT62(local_b8._2_6_,10);
              local_b0 = uVar13;
              uVar10 = sceSblServiceMailbox(lVar3,&local_b8,&local_b8);
              if (uVar10 == 0) {
                uVar10 = local_b8._4_4_;
              }
              FUN_ffffffff80da73e0(&local_b8,0x80);
              uVar8 = uVar9;
              if (-1 < (int)uVar9) {
                uVar8 = uVar10;
              }
              if (-1 < (int)uVar10) {
                uVar8 = uVar9;
              }
            }
          }
        }
        else if (iVar5 == 3) {
          *param_3 = local_d8[0] + 0xec6919900;
          *param_3 = (local_d8[0] + 0xec6919900 + DAT_ffffffff83dd68f0) * 1000000;
          uVar8 = 0;
        }
        else if (iVar5 == 4) {
          uVar8 = (uint)(DAT_ffffffff83dd68f0 != 0);
        }
      }
      *(uint *)((long)param_3 + 0xc) = uVar8;
    }
    else if (param_2 == 0xc0344e1b) {
      if (DAT_ffffffff83ddc008 != '\0') {
        bzero(&local_b8,0x80);
        local_b8 = CONCAT62(local_b8._2_6_,0xb);
        strncpy(&local_b0,param_3,0x24);
        iVar5 = sceSblServiceMailbox(lVar3,&local_b8,&local_b8);
        if (iVar5 == 0) {
          iVar5 = local_b8._4_4_;
        }
        *(int *)(param_3 + 6) = iVar5;
        goto LAB_ffffffff80b8013a;
      }
LAB_ffffffff80b7ffce:
      *(undefined4 *)(param_3 + 6) = 0x800f0a32;
    }
    else {
      if (param_2 != 0xc0584e12) goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
      if (DAT_ffffffff83ddc008 == '\0') {
        *(undefined4 *)(param_3 + 10) = 0x800f0a32;
      }
      else {
        bzero(&local_b8,0x80);
        bzero(&DAT_ffffffff83de0000,0x4000);
        uVar13 = param_3[1];
        copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
        iVar7 = copyin(uVar13,&DAT_ffffffff83de0000,0x200);
        iVar5 = -0x7ff0f5f2;
        if (iVar7 == 0) {
          local_b8 = CONCAT62(local_b8._2_6_,2);
          local_b0 = pmap_kextract(&DAT_ffffffff83dd8000);
          local_a0 = pmap_kextract(&DAT_ffffffff83de0000);
          local_a8 = (ulong)DAT_ffffffff83dd68c8;
          local_98 = param_3[2];
          local_90._0_4_ = CONCAT22(*(undefined2 *)((long)param_3 + 0x1c),(short)param_3[3]);
          local_90 = (ulong)CONCAT24(*(undefined2 *)((long)param_3 + 0x1a),(undefined4)local_90);
          memcpy(local_88,param_3 + 6,0x20);
          iVar7 = sceSblServiceMailbox(lVar3,&local_b8);
          if (iVar7 == 0 && local_b8._4_4_ == 0) {
            uVar13 = *param_3;
            if (uVar13 == 0) {
              iVar5 = 0;
            }
            else {
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              iVar7 = copyout(&DAT_ffffffff83de0200,uVar13,0x40);
              iVar5 = -0x7ff0f5f2;
              if (iVar7 == 0) {
                iVar5 = 0;
              }
            }
          }
          else {
            iVar5 = local_b8._4_4_;
            if (iVar7 != 0) {
              iVar5 = iVar7;
            }
          }
        }
        if ((local_a8._4_4_ != 0) || ((uint)local_a8 != DAT_ffffffff83dd68c8)) {
          DAT_ffffffff83dd68c8 = 0x4000;
          if ((uint)local_a8 < 0x4000) {
            DAT_ffffffff83dd68c8 = (uint)local_a8;
          }
          iVar11 = FUN_ffffffff80c31440(&DAT_ffffffff83dd8000);
          iVar7 = iVar5;
          if (-1 < iVar5) {
            iVar7 = iVar11;
          }
          if (iVar11 < 0) {
            iVar5 = iVar7;
          }
        }
        FUN_ffffffff80da73e0(&local_b8,0x80);
        FUN_ffffffff80da73e0(&DAT_ffffffff83de0000,0x4000);
        *(int *)(param_3 + 10) = iVar5;
      }
    }
    goto LAB_ffffffff80b8025a;
  }
  if (param_2 < 0xc00c4e0f) {
    if (param_2 == 0xc0044e05) {
      bzero(&local_b8,0x80);
      local_d8[0] = local_d8[0] & 0xffffffff00000000;
      DAT_ffffffff83dd68c8 = 0;
      if (DAT_ffffffff82797500 == -1) {
        iVar5 = -0x7ff0f5f2;
LAB_ffffffff80b80202:
        DAT_ffffffff83ddc004 = iVar5;
        DAT_ffffffff83ddc008 = '\x01';
        DAT_ffffffff83dd68c8 = 0;
        if (DAT_ffffffff83ddc000 == 0) {
          DAT_ffffffff83ddc000 = 0x10000;
        }
        FUN_ffffffff80da73e0(&DAT_ffffffff83dd8000,0x4000);
        FUN_ffffffff80c31440(&DAT_ffffffff83dd8000,0);
      }
      else {
        thunk_FUN_ffffffff80b1c190(&DAT_ffffffff83dd68d0,&DAT_ffffffff81c94078,0x10);
        DAT_ffffffff83dd68f0 = 0;
        iVar5 = FUN_ffffffff80da73f0();
        if ((iVar5 != 0) &&
           ((iVar5 = FUN_ffffffff80da7420(&DAT_ffffffff83dd68f0), iVar5 < 0 ||
            ((long)DAT_ffffffff83dd68f0 < -0x5d000000)))) {
          DAT_ffffffff83dd68f0 = 0;
        }
        FUN_ffffffff80da73e0(&DAT_ffffffff83dd8000,0x4000);
        uVar8 = FUN_ffffffff80c312b0(local_d8,&DAT_ffffffff83dd8000,0x4000);
        lVar3 = DAT_ffffffff82797500;
        local_b8 = CONCAT62(local_b8._2_6_,1);
        DAT_ffffffff83ddc000 = 0x10000;
        if (-1 < (int)uVar8) {
          DAT_ffffffff83ddc000 = (int)local_d8[0];
        }
        uVar10 = 0;
        if (0 < (int)uVar8) {
          uVar10 = uVar8;
        }
        local_b0 = pmap_kextract(&DAT_ffffffff83dd8000);
        local_a8 = CONCAT44(local_a8._4_4_,uVar10);
        local_98 = DAT_ffffffff83dd68f0;
        iVar7 = sceSblServiceMailbox(lVar3,&local_b8);
        if (iVar7 == 0 && local_b8._4_4_ == 0) {
          if (local_a8._4_4_ != 0) {
            DAT_ffffffff83ddc000 = local_a8._4_4_;
          }
          DAT_ffffffff83ddc004 = 0;
          DAT_ffffffff83dd68c8 = 0x4000;
          if ((uint)local_a8 < 0x4000) {
            DAT_ffffffff83dd68c8 = (uint)local_a8;
          }
          if (uVar10 != DAT_ffffffff83dd68c8) {
            FUN_ffffffff80c31440(&DAT_ffffffff83dd8000,DAT_ffffffff83dd68c8);
          }
          DAT_ffffffff83ddc008 = '\x01';
        }
        else {
          DAT_ffffffff83ddc008 = '\x01';
          iVar5 = local_b8._4_4_;
          if (iVar7 != 0) {
            iVar5 = iVar7;
          }
          if (iVar5 < 0) goto LAB_ffffffff80b80202;
        }
      }
      FUN_ffffffff80da73e0(&local_b8,0x80);
    }
    else if (param_2 != 0xc0044e06) {
      if (param_2 == 0xc0044e08) {
        uVar6 = 0x800f0a32;
        if (DAT_ffffffff83ddc008 == '\x01') {
          uVar6 = FUN_ffffffff80b80880(0,3);
        }
        *(undefined4 *)param_3 = uVar6;
        goto LAB_ffffffff80b8025a;
      }
      goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
    }
    *(undefined4 *)param_3 = 0;
    goto LAB_ffffffff80b8025a;
  }
  switch(param_2) {
  case 0xc0104e09:
    uVar6 = 0x800f0a32;
    if (DAT_ffffffff83ddc008 == '\x01') {
      uVar13 = *param_3;
      uVar14 = 1;
LAB_ffffffff80b8016e:
      uVar6 = FUN_ffffffff80b80880(uVar13,uVar14);
    }
    break;
  case 0xc0104e0a:
    uVar6 = 0x800f0a32;
    if (DAT_ffffffff83ddc008 == '\x01') {
      uVar13 = *param_3;
      uVar14 = 2;
      goto LAB_ffffffff80b8016e;
    }
    break;
  case 0xc0104e0b:
  case 0xc0104e0c:
  case 0xc0104e0d:
  case 0xc0104e0e:
  case 0xc0104e0f:
  case 0xc0104e10:
  case 0xc0104e12:
  case 0xc0104e13:
  case 0xc0104e14:
  case 0xc0104e16:
  case 0xc0104e17:
  case 0xc0104e18:
  case 0xc0104e19:
    goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
  case 0xc0104e11:
    if (DAT_ffffffff83ddc008 == '\0') {
LAB_ffffffff80b8014c:
      *(undefined4 *)((long)param_3 + 0xc) = 0x800f0a32;
    }
    else {
      bzero(&local_b8,0x80);
      bzero(&DAT_ffffffff83de0000,0x4000);
      local_b8 = CONCAT62(local_b8._2_6_,7);
      local_b0 = pmap_kextract(&DAT_ffffffff83de0000);
      uVar8 = sceSblServiceMailbox(lVar3,&local_b8,&local_b8);
      if (uVar8 == 0 && local_b8._4_4_ == 0) {
        uVar8 = (uint)param_3[1];
        uVar10 = (uint)(byte)local_a8;
        if ((int)uVar8 < (int)(uint)(byte)local_a8) {
          local_a8 = CONCAT71(local_a8._1_7_,(char)param_3[1]);
          uVar10 = uVar8;
        }
        bVar4 = (byte)uVar10;
        if (bVar4 < 0x15) {
          if (bVar4 == 0) goto LAB_ffffffff80b80325;
        }
        else {
          local_a8 = CONCAT71(local_a8._1_7_,0x14);
          bVar4 = 0x14;
        }
        uVar13 = *param_3;
        if (uVar13 != 0) {
          copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
          iVar5 = copyout(&DAT_ffffffff83de0000,uVar13,bVar4 << 3);
          uVar10 = 0x800f0a0e;
          if (iVar5 != 0) goto LAB_ffffffff80b8032c;
        }
LAB_ffffffff80b80325:
        uVar10 = (uint)(byte)local_a8;
      }
      else {
        uVar10 = local_b8._4_4_;
        if (uVar8 != 0) {
          uVar10 = uVar8;
        }
        if (-1 < (int)uVar10) goto LAB_ffffffff80b80325;
      }
LAB_ffffffff80b8032c:
      *(uint *)((long)param_3 + 0xc) = uVar10;
      FUN_ffffffff80da73e0(&local_b8,0x80);
      FUN_ffffffff80da73e0(&DAT_ffffffff83de0000,0x4000);
    }
    goto LAB_ffffffff80b8025a;
  case 0xc0104e15:
    if (DAT_ffffffff83ddc008 == '\0') goto LAB_ffffffff80b8014c;
    bzero(&local_b8,0x80);
    local_b8 = CONCAT62(local_b8._2_6_,9);
    local_b0 = *param_3;
    local_a8 = CONCAT44(local_a8._4_4_,(uint)(ushort)param_3[1]);
    iVar5 = sceSblServiceMailbox(lVar3,&local_b8,&local_b8);
    if (iVar5 == 0) {
      iVar5 = local_b8._4_4_;
    }
    *(int *)((long)param_3 + 0xc) = iVar5;
LAB_ffffffff80b8013a:
    FUN_ffffffff80da73e0(&local_b8,0x80);
    goto LAB_ffffffff80b8025a;
  case 0xc0104e1a:
    uVar6 = 0x800f0a32;
    if (DAT_ffffffff83ddc008 == '\x01') {
      uVar13 = *param_3;
      uVar14 = 4;
      goto LAB_ffffffff80b8016e;
    }
    break;
  default:
    if (param_2 == 0xc00c4e0f) {
      uVar6 = 0x800f0a32;
      if (DAT_ffffffff83ddc008 != '\x01') break;
      *(int *)param_3 = DAT_ffffffff83ddc000;
      *(int *)((long)param_3 + 4) = DAT_ffffffff83ddc004;
      *(undefined4 *)(param_3 + 1) = 0;
      goto LAB_ffffffff80b8025a;
    }
    goto switchD_ffffffff80b7f7e1_caseD_c0104e0b;
  }
  *(undefined4 *)(param_3 + 1) = uVar6;
LAB_ffffffff80b8025a:
  uVar14 = 0;
switchD_ffffffff80b7f7e1_caseD_c0104e0b:
  sx_xunlock(&DAT_ffffffff83dd68a0,0,0);
LAB_ffffffff80b8026d:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar14;
}

