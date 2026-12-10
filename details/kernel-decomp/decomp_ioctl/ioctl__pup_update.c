// ioctl__pup_update @ ffffffff80525300  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: B:func-arg | other evidence: pup_update_ioctl (cdevsw) */

int ioctl__pup_update(long param_1,long param_2,ulong *param_3)

{
  long lVar1;
  long lVar2;
  ulong uVar3;
  ulong uVar4;
  size_t __size;
  code *pcVar5;
  ushort uVar6;
  ulong uVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  void *pvVar11;
  undefined8 uVar12;
  ulong uVar13;
  ulong uVar14;
  long *in_GS_OFFSET;
  undefined8 local_d8;
  ulong local_d0;
  undefined8 local_c8;
  long local_c0;
  undefined8 local_b8;
  long local_b0;
  ulong local_a8;
  ulong local_a0;
  ulong local_98;
  undefined8 local_90;
  undefined4 local_88;
  undefined4 local_84 [19];
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar1 = *(long *)(param_1 + 0xa8);
  sx_xlock(lVar1 + 8,0,0,0);
  iVar8 = 0x16;
  if (param_2 < 0xc0184402) {
    if (param_2 < 0xc0104401) {
      if (param_2 == 0x20004407) {
        bzero(&local_b8,0x80);
        local_b8 = 0x11;
        iVar10 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8,&local_b8);
        iVar8 = 5;
        if (iVar10 != 0) goto switchD_ffffffff8052538d_caseD_c0104402;
        iVar8 = 0x2d;
        uVar9 = local_b8._4_4_ + 0x37;
        if (0x37 < uVar9) goto switchD_ffffffff8052538d_caseD_c0104402;
        if (local_b8._4_4_ != 0) goto LAB_ffffffff80525deb;
        DAT_ffffffff8368a580 = DAT_ffffffff83690004;
        _DAT_ffffffff8368a584 = DAT_ffffffff83690008;
      }
      else if (param_2 == 0xc001440f) {
        *(undefined1 *)param_3 = 0xe;
      }
      else {
        if (param_2 != 0xc004440d) goto switchD_ffffffff8052538d_caseD_c0104402;
        iVar8 = FUN_ffffffff807bca60();
        *(uint *)param_3 = (uint)(iVar8 == 0);
      }
      iVar8 = 0;
      goto switchD_ffffffff8052538d_caseD_c0104402;
    }
    switch(param_2) {
    case 0xc0104401:
      uVar14 = *param_3;
      if ((uVar14 == 0) || (param_3[1] != 0x400)) break;
      lVar2 = *(long *)(lVar1 + 0x30);
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar8 = copyin(uVar14,lVar2 + 800,0x400);
      if (iVar8 != 0) break;
      bzero(&local_b8,0x80);
      local_b8 = 0xf;
      local_b0 = *(long *)(lVar1 + 0x38) + 800;
      local_a8 = 0x400;
      local_a0 = 0;
      goto LAB_ffffffff80525dba;
    case 0xc0104408:
      uVar14 = *param_3;
      if ((uVar14 == 0) || (param_3[1] != 400)) break;
      bzero(&local_b8,0x80);
      local_b8 = 0xd;
      local_b0 = *(long *)(lVar1 + 0x38);
      local_a8 = 0;
      iVar10 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8,&local_b8);
      iVar8 = 5;
      if (iVar10 != 0) break;
      iVar8 = 0x2d;
      uVar9 = local_b8._4_4_ + 0x37;
      if (0x37 < uVar9) break;
      if (local_b8._4_4_ == 0) {
        uVar12 = *(undefined8 *)(lVar1 + 0x30);
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar8 = copyout(uVar12,uVar14,400);
        break;
      }
      goto LAB_ffffffff80525deb;
    case 0xc010440c:
      iVar10 = FUN_ffffffff808e6660();
      iVar8 = 0x13;
      if (iVar10 == 0) {
        uVar14 = *param_3;
        if (uVar14 == 0) {
          iVar8 = 0x16;
        }
        else {
          iVar8 = 0x16;
          if (param_3[1] == 0x1000) {
            pvVar11 = malloc(0x1000);
            iVar8 = FUN_ffffffff805ab020(pvVar11);
            if (iVar8 == 0) {
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              iVar8 = copyout(pvVar11,uVar14,0x1000);
            }
            free(pvVar11);
          }
        }
      }
      break;
    case 0xc010440e:
      uVar14 = *param_3;
      __size = param_3[1];
      bzero(&local_b8,0x80);
      if (0xfffffffffff85edf < __size - 0x7a121 && uVar14 != 0) {
        pvVar11 = malloc(__size);
        local_c0 = 0;
        copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
        iVar8 = copyin(uVar14,pvVar11,__size);
        if ((iVar8 == 0) &&
           (iVar8 = FUN_ffffffff80842c60
                              (&local_c0,&local_c8,pvVar11,__size,&DAT_ffffffff83694000,0x4000),
           iVar8 == 0)) {
          local_b8 = 0x20;
          local_b0 = local_c0;
          local_a8 = (__size + 0xff >> 8) << 0x20;
          local_a0 = 0;
          iVar10 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8);
          iVar8 = 5;
          if (iVar10 == 0) {
            iVar8 = 0x2d;
            if (local_b8._4_4_ + 0x37U < 0x38) {
              iVar8 = *(int *)(&DAT_ffffffff815f47b0 + (ulong)(local_b8._4_4_ + 0x37U) * 4);
            }
          }
          FUN_ffffffff80842c80(local_c8);
        }
        free(pvVar11);
      }
      break;
    case 0xc0104410:
      uVar14 = *param_3;
      if ((uVar14 == 0) || (param_3[1] != 400)) break;
      uVar12 = *(undefined8 *)(lVar1 + 0x30);
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar8 = copyin(uVar14,uVar12,400);
      if (iVar8 != 0) break;
      bzero(&local_b8,0x80);
      local_b8 = 0x12;
      local_b0 = *(long *)(lVar1 + 0x38);
      local_a8 = 0;
LAB_ffffffff80525dba:
      iVar10 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8,&local_b8);
      iVar8 = 5;
      if (iVar10 == 0) {
        iVar8 = 0x2d;
        uVar9 = local_b8._4_4_ + 0x37;
        if (uVar9 < 0x38) {
LAB_ffffffff80525deb:
          iVar8 = *(int *)(&DAT_ffffffff815f47b0 + (ulong)uVar9 * 4);
        }
      }
    }
    goto switchD_ffffffff8052538d_caseD_c0104402;
  }
  switch(param_2) {
  case 0xc0184402:
    uVar14 = *param_3;
    uVar3 = param_3[1];
    uVar4 = param_3[2];
    bzero(&local_b8,0x80);
    local_b8 = 0x10;
    uVar13 = uVar14 & 0xffffffffffffc000;
    uVar14 = ((uVar14 + uVar3) - uVar13) + 0x3fff >> 0xe;
    if (uVar14 != 1) {
      printf("ERROR: %s(%d) PUP:hdrPageNum:%d\n","decrypt_pup_header",0x278,uVar14);
      iVar8 = 0x16;
      break;
    }
    iVar8 = extract_and_hold_user(&local_c0,uVar13,*(undefined8 *)(*in_GS_OFFSET + 8));
    if (iVar8 != 0) {
      printf("ERROR: %s(%d) PUP:user:%x\n","decrypt_pup_header",0x282,iVar8);
      iVar8 = 0xc;
      break;
    }
    local_b0 = *(long *)(local_c0 + 0x30);
    local_98 = 0;
    local_a0 = *(long *)(lVar1 + 0x38) + 800;
    local_90 = 0;
    local_a8 = uVar3;
    local_88 = (int)uVar4;
    FUN_ffffffff80524e10(local_84,&local_90);
    iVar8 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8);
    if (iVar8 == 0) {
      iVar8 = 0x2d;
      if (0x37 < local_b8._4_4_ + 0x37U) goto LAB_ffffffff80525e2b;
      if (local_b8._4_4_ != 0) {
        iVar8 = *(int *)(&DAT_ffffffff815f47b0 + (ulong)(local_b8._4_4_ + 0x37U) * 4);
        goto LAB_ffffffff80525e2b;
      }
      iVar8 = 0;
      DAT_ffffffff83690004 = (undefined2)local_88;
      DAT_ffffffff83690008 = local_84[0];
    }
    else {
      printf("ERROR: %s(%d) PUP:mail:%x\n","decrypt_pup_header",0x295,iVar8);
      iVar8 = 5;
LAB_ffffffff80525e2b:
      printf("ERROR: %s(%d) PUP:error:%x\n","decrypt_pup_header",0x29d,iVar8);
    }
    goto LAB_ffffffff80525e48;
  case 0xc0184403:
    uVar4 = *param_3;
    uVar14 = param_3[1];
    uVar3 = param_3[2];
    bzero(&local_b8,0x80);
    local_b8 = 2;
    uVar13 = uVar14 & 0xffffffffffffc000;
    if ((((uVar14 + uVar3) - uVar13) + 0x3fff & 0xffffffffffffc000) != 0x4000) break;
    iVar10 = extract_and_hold_user(&local_c0,uVar13,*(undefined8 *)(*in_GS_OFFSET + 8));
    iVar8 = 0xc;
    if (iVar10 != 0) break;
    local_b0 = *(long *)(local_c0 + 0x30);
    local_a0 = (ulong)(ushort)uVar4;
    local_a8 = uVar3;
    goto LAB_ffffffff8052597d;
  case 0xc0184404:
    uVar4 = *param_3;
    uVar14 = param_3[1];
    uVar3 = param_3[2];
    bzero(&local_b8,0x80);
    local_b8 = 3;
    uVar13 = uVar14 & 0xffffffffffffc000;
    if ((((uVar14 + uVar3) - uVar13) + 0x3fff & 0xffffffffffffc000) != 0x4000) break;
    iVar10 = extract_and_hold_user(&local_c0,uVar13,*(undefined8 *)(*in_GS_OFFSET + 8));
    iVar8 = 0xc;
    if (iVar10 != 0) break;
    local_b0 = *(long *)(local_c0 + 0x30);
    local_a0 = 0;
    local_98 = (ulong)(ushort)uVar4;
    local_a8 = uVar3;
LAB_ffffffff8052597d:
    iVar10 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8);
    iVar8 = 5;
    if (iVar10 == 0) {
      iVar8 = 0x2d;
      if (local_b8._4_4_ + 0x37U < 0x38) {
        iVar8 = *(int *)(&DAT_ffffffff815f47b0 + (ulong)(local_b8._4_4_ + 0x37U) * 4);
      }
    }
LAB_ffffffff80525e48:
    vm_page_unhold_pages(&local_c0,1);
    break;
  case 0xc0184405:
    uVar4 = *param_3;
    uVar14 = param_3[1];
    uVar3 = param_3[2];
    bzero(&local_b8,0x80);
    local_b8 = 4;
    local_c0 = 0;
    iVar8 = FUN_ffffffff80842a40(&local_c0,&local_c8,uVar14,uVar3,&DAT_ffffffff83694000,0x4000);
    if (iVar8 == 0) {
      local_b0 = local_c0;
      local_a8 = (ulong)(ushort)uVar4;
      iVar10 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8);
      iVar8 = 5;
      if (iVar10 == 0) {
        iVar8 = 0x2d;
        if (local_b8._4_4_ + 0x37U < 0x38) {
          iVar8 = *(int *)(&DAT_ffffffff815f47b0 + (ulong)(local_b8._4_4_ + 0x37U) * 4);
        }
      }
      FUN_ffffffff80842c80(local_c8);
    }
    break;
  case 0xc0184406:
  case 0xc0184407:
  case 0xc0184408:
  case 0xc0184409:
    break;
  case 0xc018440a:
    iVar8 = FUN_ffffffff808e6660();
    uVar6 = (ushort)*param_3;
    uVar14 = param_3[1];
    uVar3 = param_3[2];
    uVar12 = 0;
    goto joined_r0xffffffff805256d1;
  case 0xc018440b:
    iVar8 = FUN_ffffffff808e6660();
    uVar6 = (ushort)*param_3;
    uVar14 = param_3[1];
    uVar3 = param_3[2];
    uVar12 = 1;
joined_r0xffffffff805256d1:
    if (iVar8 == 0) {
      iVar8 = FUN_ffffffff80526100();
    }
    else {
      iVar8 = FUN_ffffffff80525f40(uVar6,uVar14,uVar3,uVar12);
    }
    break;
  default:
    if (param_2 == 0xc0284406) {
      uVar7 = *param_3;
      uVar14 = param_3[3];
      uVar3 = param_3[1];
      uVar4 = param_3[2];
      uVar13 = param_3[4];
      bzero(&local_b8,0x80);
      local_b8 = 5;
      local_c0 = 0;
      iVar8 = FUN_ffffffff80842a40(&local_c0,&local_c8,uVar3,uVar4,&DAT_ffffffff83694000,0x4000);
      if (iVar8 == 0) {
        iVar8 = 0;
        uVar9 = DAT_ffffffff83694010 * 0x10 + 0x20;
        if (uVar9 < 0x3fd1) {
          local_d0 = 0;
          iVar8 = FUN_ffffffff80842a40
                            (&local_d0,&local_d8,uVar14,uVar13,&DAT_ffffffff83694000 + uVar9,
                             0x4000 - (ulong)uVar9);
          if (iVar8 == 0) {
            local_b0 = local_c0;
            local_a8 = local_d0;
            local_a0 = (ulong)(uint)uVar7;
            iVar10 = sceSblServiceMailbox(*(undefined8 *)(lVar1 + 0x28),&local_b8);
            iVar8 = 5;
            if (iVar10 == 0) {
              iVar8 = 0x2d;
              if (local_b8._4_4_ + 0x37U < 0x38) {
                iVar8 = *(int *)(&DAT_ffffffff815f47b0 + (ulong)(local_b8._4_4_ + 0x37U) * 4);
              }
            }
            FUN_ffffffff80842c80(local_d8);
          }
        }
        FUN_ffffffff80842c80(local_c8);
      }
    }
  }
switchD_ffffffff8052538d_caseD_c0104402:
  sx_xunlock(lVar1 + 8,0,0);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  return iVar8;
}

