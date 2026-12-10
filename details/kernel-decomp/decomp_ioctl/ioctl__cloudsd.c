// ioctl__cloudsd @ ffffffff80eadfa0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__cloudsd(long param_1,undefined8 param_2,undefined8 *param_3)

{
  uint uVar1;
  long lVar2;
  code *pcVar3;
  long lVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined8 uVar8;
  void *__ptr;
  uint uVar9;
  undefined8 *in_GS_OFFSET;
  long local_140;
  undefined8 local_138;
  uint local_130;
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
  lVar2 = *(long *)(param_1 + 0xa8);
  if (lVar2 == 0) {
    uVar8 = 0x13;
    goto LAB_ffffffff80eae822;
  }
  switch(param_2) {
  case 0xc0304301:
    uVar9 = *(uint *)(param_3 + 2);
    iVar5 = -0x25;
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
    if ((*(uint *)(param_3 + 3) | *(uint *)((long)param_3 + 0x14)) < 2 && (uVar9 & 0xfffffffe) == 2)
    {
      local_138 = 1;
      local_128 = (ulong)*(uint *)(param_3 + 3);
      local_130 = uVar9;
      local_12c = *(uint *)((long)param_3 + 0x14);
      memcpy((long)&local_128 + 4,param_3,0x10);
      sx_xlock(lVar2 + 8,0,0,0);
      iVar7 = -0x10;
      if (*(int *)(lVar2 + 0x120) == 0) {
        iVar7 = sceSblServiceSpawn("80021010",0,0,0,0,1,&local_140);
        if (iVar7 == 0) {
          iVar5 = sceSblServiceMailbox(local_140,&local_138);
          if (iVar5 == 0 && local_138._4_4_ == 0) {
            *(uint *)(lVar2 + 0x28) = uVar9;
            memcpy(lVar2 + 0x50,&local_130,0x20);
            *(undefined4 *)(lVar2 + 0x70) = 0x20;
            memcpy(lVar2 + 0x2c,&local_110,0x10);
            *(undefined4 *)(lVar2 + 0x3c) = 0x80;
            *(undefined4 *)(lVar2 + 0x120) = 1;
            iVar7 = 0;
          }
          else {
            iVar7 = local_138._4_4_;
            if (iVar5 != 0) {
              iVar7 = iVar5;
            }
          }
        }
      }
      lVar4 = local_140;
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
        iVar5 = sceSblServiceMailbox(local_140,&local_b8);
        if (iVar5 == 0) {
          sceSblServiceWaitForExit(lVar4);
        }
      }
      goto LAB_ffffffff80eae809;
    }
    break;
  case 0xc0304302:
    iVar5 = 0;
    sx_xlock(lVar2 + 8,0,0,0);
    if (*(int *)(lVar2 + 0x120) != 0) {
      FUN_ffffffff80a80890(lVar2 + 0x50,0,0x20);
      FUN_ffffffff80a80890(lVar2 + 0x2c,0,0x10);
      *(undefined4 *)(lVar2 + 0x120) = 0;
    }
    goto LAB_ffffffff80eae663;
  case 0xc0304303:
    local_b8 = 0;
    iVar5 = -0x16;
    uVar9 = *(uint *)(param_3 + 3);
    if (uVar9 < 0x401) {
      uVar8 = param_3[2];
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar7 = copyin(uVar8,&DAT_ffffffff84034000,uVar9);
      iVar5 = -0xe;
      if (iVar7 == 0) {
        iVar5 = FUN_ffffffff80eae890(lVar2,&local_b8,uVar9);
        uVar8 = local_b8;
        if (iVar5 == 0) {
          iVar7 = FUN_ffffffff80eaeb30(&DAT_ffffffff84038000,*param_3,local_b8);
          iVar5 = -0xe;
          if (iVar7 == 0) {
            *(int *)(param_3 + 1) = (int)uVar8;
            iVar5 = 0;
          }
        }
      }
    }
    break;
  case 0xc0304304:
    uVar9 = *(uint *)(param_3 + 3);
    uVar1 = *(uint *)(param_3 + 1);
    iVar5 = -0x16;
    if (uVar1 < 0x181 && uVar9 < 0x401) {
      uVar8 = *param_3;
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar6 = copyin(uVar8,&DAT_ffffffff84038000,uVar1);
      iVar5 = -0xe;
      iVar7 = -0xe;
      if (iVar6 != 0) goto LAB_ffffffff80eae815;
      iVar7 = FUN_ffffffff80eae850(param_3[2],uVar9);
      if (iVar7 == 0) {
        iVar5 = FUN_ffffffff80eaeb80(lVar2,uVar1,uVar9);
      }
    }
    break;
  case 0xc0304305:
    uVar9 = *(uint *)(param_3 + 2);
    iVar5 = -0x16;
    if (0x8000 < uVar9) break;
    __ptr = malloc(0x8000);
    uVar8 = param_3[1];
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar7 = copyin(uVar8,__ptr,uVar9);
    if (iVar7 == 0) {
      iVar7 = FUN_ffffffff80eaee10(lVar2,__ptr,__ptr,uVar9);
      if (iVar7 == 0) {
        uVar8 = *param_3;
LAB_ffffffff80eae6e9:
        iVar5 = FUN_ffffffff80eaeb30(__ptr,uVar8,uVar9);
        iVar7 = -0xe;
        if (iVar5 == 0) {
          iVar7 = 0;
        }
      }
LAB_ffffffff80eae700:
      free(__ptr);
      goto LAB_ffffffff80eae815;
    }
LAB_ffffffff80eae642:
    free(__ptr);
    iVar7 = -0xe;
    goto LAB_ffffffff80eae815;
  case 0xc0304306:
    uVar9 = *(uint *)(param_3 + 2);
    iVar5 = -0x16;
    if (uVar9 < 0x8001) {
      __ptr = malloc(0x8000);
      uVar8 = *param_3;
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar7 = copyin(uVar8,__ptr,uVar9);
      if (iVar7 == 0) {
        iVar7 = FUN_ffffffff80eaef10(lVar2,__ptr,__ptr,uVar9);
        if (iVar7 == 0) {
          uVar8 = param_3[1];
          goto LAB_ffffffff80eae6e9;
        }
        goto LAB_ffffffff80eae700;
      }
      goto LAB_ffffffff80eae642;
    }
    break;
  case 0xc0304307:
    iVar5 = 0;
    sx_xlock(lVar2 + 8,0,0,0);
    if (*(int *)(lVar2 + 0x120) == 0) {
      iVar5 = -0x32;
    }
    else {
      memcpy(lVar2 + 0x40,(long)param_3 + 0x14,0x10);
    }
LAB_ffffffff80eae663:
    sx_xunlock(lVar2 + 8,0,0);
    break;
  case 0xc0304308:
    sx_xlock(lVar2 + 8,0,0,0);
    if (*(int *)(lVar2 + 0x120) == 0) {
LAB_ffffffff80eae652:
      iVar7 = -0x32;
    }
    else {
      uVar8 = *in_GS_OFFSET;
      FUN_ffffffff8093f830(uVar8,&DAT_ffffffff8403c000,0);
      iVar7 = FUN_ffffffff80b1bf60(lVar2 + 0x74,lVar2 + 0x50,0x20);
      FUN_ffffffff8093f970(uVar8,&DAT_ffffffff8403c000);
      iVar7 = (uint)(iVar7 == 0) * 5 + -5;
    }
    goto LAB_ffffffff80eae809;
  case 0xc0304309:
    uVar9 = *(uint *)(param_3 + 3);
    iVar5 = -0x16;
    if (uVar9 < 0x8001) {
      __ptr = malloc(0x8000);
      uVar8 = param_3[2];
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar7 = copyin(uVar8,__ptr,uVar9);
      if (iVar7 == 0) {
        iVar7 = FUN_ffffffff80eaf050(lVar2,__ptr,uVar9);
        free(__ptr);
        goto LAB_ffffffff80eae815;
      }
      goto LAB_ffffffff80eae642;
    }
    break;
  case 0xc030430a:
    local_a0 = 0;
    local_a8 = 0;
    local_b0 = 0;
    local_b8 = 0;
    sx_xlock(lVar2 + 8,0,0,0);
    if (*(int *)(lVar2 + 0x120) == 0) goto LAB_ffffffff80eae652;
    uVar8 = *in_GS_OFFSET;
    FUN_ffffffff8093f830(uVar8,&DAT_ffffffff8403c000,0);
    iVar5 = FUN_ffffffff80b1c070(&local_b8,lVar2 + 0x74);
    FUN_ffffffff8093f970(uVar8,&DAT_ffffffff8403c000);
    iVar7 = -5;
    if (iVar5 == 0) {
      sx_xunlock(lVar2 + 8,0,0);
      uVar8 = *param_3;
      copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
      iVar5 = copyout(&local_b8,uVar8,0x20);
      iVar7 = -0xe;
      if (iVar5 == 0) {
        *(undefined4 *)(param_3 + 1) = 0x20;
        iVar7 = 0;
      }
      goto LAB_ffffffff80eae815;
    }
LAB_ffffffff80eae809:
    sx_xunlock(lVar2 + 8,0,0);
LAB_ffffffff80eae815:
    iVar5 = iVar7;
    break;
  default:
    uVar8 = 0xfffffffd;
    goto LAB_ffffffff80eae822;
  }
  uVar8 = 0;
  *(int *)(param_3 + 5) = iVar5;
LAB_ffffffff80eae822:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar8;
}

