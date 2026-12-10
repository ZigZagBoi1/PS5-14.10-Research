// ioctl__bar @ ffffffff80eb6710  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: cdevsw */

undefined8 ioctl__bar(undefined8 param_1,long param_2,ulong *param_3)

{
  ulong uVar1;
  code *pcVar2;
  int iVar3;
  uint uVar4;
  void *pvVar5;
  undefined8 uVar6;
  ulong uVar7;
  long lVar8;
  uint uVar9;
  ulong uVar10;
  ulong uVar11;
  uint uVar12;
  ulong uVar13;
  ulong uVar14;
  ulong uVar15;
  undefined8 *in_GS_OFFSET;
  undefined8 local_138;
  ulong local_130;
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
  switch(param_2) {
  case 0xc0684201:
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
    local_b8 = 1;
    sx_xlock(&DAT_ffffffff8404b3f8,0,0,0);
    if ((DAT_ffffffff82e42888 == -1) &&
       (uVar9 = sceSblServiceSpawn("80021011",0,0,0,0,1,&DAT_ffffffff82e42888), uVar9 != 0)) {
LAB_ffffffff80eb7233:
      DAT_ffffffff82e42888 = -1;
    }
    else {
      uVar12 = sceSblServiceMailbox(DAT_ffffffff82e42888,&local_b8);
      if (uVar12 == 0 && local_b8._4_4_ == 0) {
        uVar9 = 0;
        *(uint *)param_3 = (uint)local_b0;
        _DAT_ffffffff8404b418 = _DAT_ffffffff8404b418 + 1;
      }
      else {
        uVar9 = local_b8._4_4_;
        if (uVar12 != 0) {
          uVar9 = uVar12;
        }
      }
    }
    break;
  case 0xc0684202:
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
    local_138 = 2;
    uVar9 = 0;
    local_130 = (ulong)(uint)*param_3;
    sx_xlock(&DAT_ffffffff8404b3f8,0,0,0);
    uVar4 = sceSblServiceMailbox(DAT_ffffffff82e42888,&local_138);
    lVar8 = DAT_ffffffff82e42888;
    uVar12 = local_138._4_4_;
    if (uVar4 == 0 && local_138._4_4_ == 0) {
      _DAT_ffffffff8404b418 = _DAT_ffffffff8404b418 + -1;
      if (_DAT_ffffffff8404b418 == 0) {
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
        iVar3 = sceSblServiceMailbox(DAT_ffffffff82e42888,&local_b8);
        uVar9 = 0;
        if (iVar3 == 0) {
          sceSblServiceWaitForExit(lVar8);
        }
        goto LAB_ffffffff80eb7233;
      }
    }
    else {
LAB_ffffffff80eb6f7d:
      uVar9 = uVar12;
      if (uVar4 != 0) {
        uVar9 = uVar4;
      }
    }
    break;
  case 0xc0684203:
    local_b0 = *param_3;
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
    local_b8 = 3;
    local_a8 = (ulong)(uint)param_3[1];
    memcpy((long)&local_a8 + 4,(uint *)((long)param_3 + 0xc),0x10);
    memcpy((long)&local_98 + 4,(uint *)((long)param_3 + 0x1c),0xc);
    sx_xlock(&DAT_ffffffff8404b3f8,0,0,0);
    uVar9 = sceSblServiceMailbox(DAT_ffffffff82e42888,&local_b8);
    if (uVar9 == 0) {
      uVar9 = local_b8._4_4_;
    }
    break;
  case 0xc0684204:
    uVar15 = (ulong)(uint)param_3[8];
    uVar9 = 0xffffffea;
    if (uVar15 < 0x200001) {
      pvVar5 = malloc(uVar15 + 0x3fff);
      uVar1 = param_3[7];
      uVar10 = (long)pvVar5 + 0x3fffU & 0xffffffffffffc000;
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar3 = copyin(uVar1,uVar10,uVar15);
      uVar9 = 0xfffffff2;
      if (iVar3 == 0) {
        uVar9 = 0;
        uVar1 = *param_3;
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
        local_b8 = 4;
        sx_xlock(&DAT_ffffffff8404b3f8,0,0,0);
        if (uVar15 != 0) {
          do {
            uVar11 = FUN_ffffffff80aee460(&DAT_ffffffff83d88ff8,uVar10);
            uVar9 = 0xfffffff2;
            if (uVar11 == 0) goto LAB_ffffffff80eb7308;
            uVar12 = (uint)uVar10 & 0x3fff;
            uVar4 = 0x4000;
            iVar3 = 0;
            do {
              lVar8 = FUN_ffffffff80aee460(&DAT_ffffffff83d88ff8,(uVar4 - 0x4000) + uVar10);
              if ((lVar8 == 0) || ((uVar4 - 0x4000) + uVar11 != lVar8)) break;
              uVar13 = (ulong)uVar4;
              iVar3 = iVar3 + 1;
              uVar4 = uVar4 + 0x4000;
            } while (uVar13 - uVar12 < uVar15);
            if (iVar3 == 0) goto LAB_ffffffff80eb7308;
            uVar12 = iVar3 * 0x4000 - uVar12;
            uVar13 = (ulong)uVar12;
            if ((uint)uVar15 <= uVar12) {
              uVar13 = uVar15 & 0xffffffff;
            }
            local_b0 = CONCAT44((int)uVar13,(uint)uVar1);
            local_a8 = uVar11;
            uVar12 = sceSblServiceMailbox(DAT_ffffffff82e42888,&local_b8);
            if (uVar12 != 0 || local_b8._4_4_ != 0) {
              uVar9 = local_b8._4_4_;
              if (uVar12 != 0) {
                uVar9 = uVar12;
              }
              goto LAB_ffffffff80eb7308;
            }
            uVar10 = uVar10 + uVar13;
            uVar15 = uVar15 - uVar13;
          } while (uVar15 != 0);
          uVar9 = 0;
        }
LAB_ffffffff80eb7308:
        sx_xunlock(&DAT_ffffffff8404b3f8,0,0);
      }
      if (pvVar5 != (void *)0x0) {
        free(pvVar5);
      }
    }
    goto LAB_ffffffff80eb724e;
  case 0xc0684205:
  case 0xc0684206:
    uVar15 = (ulong)(uint)param_3[10];
    uVar9 = 0xffffffea;
    if (uVar15 < 0x200001) {
      pvVar5 = malloc(uVar15 + 0x3fff);
      uVar1 = param_3[9];
      uVar10 = (long)pvVar5 + 0x3fffU & 0xffffffffffffc000;
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar3 = copyin(uVar1,uVar10,uVar15);
      uVar9 = 0xfffffff2;
      if (iVar3 == 0) {
        uVar1 = *param_3;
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
        local_b8 = (ulong)(ushort)(6 - ((param_2 - 0xc0684205U & 0xfffffffffffffffd) == 0));
        sx_xlock(&DAT_ffffffff8404b3f8,0,0,0);
        if (uVar15 != 0) {
          uVar11 = uVar15;
          uVar13 = uVar10;
          do {
            uVar7 = FUN_ffffffff80aee460(&DAT_ffffffff83d88ff8,uVar13);
            if (uVar7 == 0) {
LAB_ffffffff80eb7280:
              sx_xunlock(&DAT_ffffffff8404b3f8,0,0);
              uVar9 = 0xfffffff2;
              goto LAB_ffffffff80eb72e2;
            }
            uVar12 = (uint)uVar13 & 0x3fff;
            uVar9 = 0x4000;
            iVar3 = 0;
            do {
              lVar8 = FUN_ffffffff80aee460(&DAT_ffffffff83d88ff8,(uVar9 - 0x4000) + uVar13);
              if ((lVar8 == 0) || ((uVar9 - 0x4000) + uVar7 != lVar8)) break;
              uVar14 = (ulong)uVar9;
              iVar3 = iVar3 + 1;
              uVar9 = uVar9 + 0x4000;
            } while (uVar14 - uVar12 < uVar11);
            if (iVar3 == 0) goto LAB_ffffffff80eb7280;
            uVar12 = iVar3 * 0x4000 - uVar12;
            uVar14 = (ulong)uVar12;
            if ((uint)uVar11 <= uVar12) {
              uVar14 = uVar11 & 0xffffffff;
            }
            local_b0 = CONCAT44((int)uVar14,(uint)uVar1);
            local_a8 = uVar7;
            uVar12 = sceSblServiceMailbox(DAT_ffffffff82e42888,&local_b8);
            if (uVar12 != 0 || local_b8._4_4_ != 0) {
              uVar9 = local_b8._4_4_;
              if (uVar12 != 0) {
                uVar9 = uVar12;
              }
              sx_xunlock(&DAT_ffffffff8404b3f8,0,0);
              if (uVar9 != 0) goto LAB_ffffffff80eb72e2;
              goto LAB_ffffffff80eb71c2;
            }
            uVar13 = uVar13 + uVar14;
            uVar11 = uVar11 - uVar14;
          } while (uVar11 != 0);
        }
        sx_xunlock(&DAT_ffffffff8404b3f8,0,0);
LAB_ffffffff80eb71c2:
        uVar1 = param_3[0xb];
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar3 = copyout(uVar10,uVar1,uVar15);
        uVar9 = 0xfffffff2;
        if (iVar3 == 0) {
          uVar9 = 0;
        }
      }
LAB_ffffffff80eb72e2:
      if (pvVar5 != (void *)0x0) {
        free(pvVar5);
      }
    }
    goto LAB_ffffffff80eb724e;
  case 0xc0684207:
  case 0xc0684208:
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
    uVar15 = param_2 - 0xc0684205;
    local_b8 = (ulong)(ushort)(((uVar15 & 0xfffffffffffffffd) != 0) + 7);
    local_b0 = (ulong)(uint)*param_3;
    if ((uVar15 & 0xfffffffffffffffd) != 0) {
      memcpy((long)&local_b0 + 4,param_3 + 5,0x10);
    }
    uVar9 = 0;
    sx_xlock(&DAT_ffffffff8404b3f8,0,0,0);
    uVar4 = sceSblServiceMailbox(DAT_ffffffff82e42888,&local_b8);
    uVar12 = local_b8._4_4_;
    if (uVar4 != 0 || local_b8._4_4_ != 0) goto LAB_ffffffff80eb6f7d;
    if ((uVar15 & 0xfffffffffffffffd) == 0) {
      memcpy(param_3 + 5,(long)&local_b0 + 4,0x10);
    }
    break;
  default:
    uVar6 = 0xfffffffd;
    goto LAB_ffffffff80eb7254;
  }
  sx_xunlock(&DAT_ffffffff8404b3f8,0,0);
LAB_ffffffff80eb724e:
  uVar6 = 0;
  *(uint *)(param_3 + 0xc) = uVar9;
LAB_ffffffff80eb7254:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar6;
}

