// dl_get_info2_body_6ffaa0 @ ffffffff806ffaa0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg */

undefined4
dl_get_info2_body_6ffaa0(long param_1,long param_2,uint param_3,ulong param_4,undefined8 param_5)

{
  undefined8 *puVar1;
  code *pcVar2;
  long lVar3;
  int iVar4;
  undefined8 uVar5;
  long lVar6;
  long *plVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  int iVar10;
  ulong uVar11;
  uint uVar12;
  uint uVar13;
  long *plVar14;
  undefined4 uVar15;
  long *plVar16;
  undefined8 *in_GS_OFFSET;
  undefined4 local_afc;
  undefined1 **local_af0;
  undefined4 local_ae8;
  undefined8 local_ae0;
  undefined8 local_ad8;
  undefined8 local_ad0;
  undefined8 local_ac8;
  undefined1 *local_ac0;
  undefined8 local_ab8;
  undefined1 local_ab0 [8];
  int local_aa8;
  uint local_aa4;
  undefined4 local_aa0;
  undefined4 local_a9c;
  undefined4 local_a98;
  undefined1 local_a90 [127];
  undefined1 local_a11;
  ulong local_a10;
  undefined8 local_a08;
  undefined4 local_a00;
  undefined4 local_9fc;
  long local_9f8;
  undefined4 local_9f0;
  undefined4 local_9ec;
  undefined8 local_9e8;
  undefined8 local_9e0;
  undefined8 local_9d8;
  undefined8 local_9d0;
  undefined8 local_9c8;
  undefined8 local_9c0;
  undefined8 local_9b8 [2];
  uint local_9a8 [44];
  ulong local_8f8;
  undefined8 auStack_8f0 [128];
  ulong local_4f0;
  undefined2 local_4e8;
  undefined2 local_4e6;
  undefined1 local_4e0 [20];
  undefined4 local_4cc;
  undefined1 local_4c8 [127];
  undefined1 local_449;
  undefined4 local_448;
  undefined1 local_444 [1023];
  undefined1 local_45;
  undefined8 local_40;
  long local_38;
  
  uVar15 = 0x2d;
  local_38 = __stack_chk_guard;
  if (*(long *)(param_2 + 1000) == 0) goto LAB_ffffffff80700121;
  sx_xlock(*(long *)(param_2 + 1000) + 0x70,0,0,0);
  plVar16 = *(long **)(param_2 + 1000);
  if (*(long *)plVar16[2] == 0) {
    sx_xunlock(plVar16 + 0xe,0,0);
    goto LAB_ffffffff80700121;
  }
  plVar14 = plVar16;
  do {
    plVar14 = (long *)*plVar14;
    if (plVar14 == (long *)0x0) {
      sx_xunlock(plVar16 + 0xe,0,0);
      uVar15 = 0x16;
      goto LAB_ffffffff80700121;
    }
  } while (plVar14[5] != param_4);
  if (((*(byte *)((long)plVar14 + 0x11c) & 1) == 0) || (*(int *)(param_2 + 0xca0) != 0)) {
    local_afc = 1;
  }
  else {
    local_afc = 0;
  }
  iVar4 = FUN_ffffffff80554e90(plVar14[1]);
  if (iVar4 == 0) {
    uVar5 = FUN_ffffffff80554f20(plVar14[1]);
  }
  else {
    uVar5 = FUN_ffffffff80554ef0();
  }
  bzero(local_a90,0xa58);
  strncpy(local_a90,uVar5,0x80);
  local_a11 = 0;
  local_a08 = 0;
  local_a10 = param_4;
  if ((*(byte *)((long)plVar14 + 0x11c) & 1) == 0) {
    lVar6 = FUN_ffffffff80d53690(*(undefined8 *)(param_2 + 1000),param_4 & 0xffffffff);
    if (lVar6 != 0) {
      uVar9 = *(undefined8 *)(lVar6 + 0x168);
      if (param_2 == *(long *)(param_1 + 8)) {
        copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
        iVar4 = copyin_460eb0(uVar9,local_ab0,0x20);
        local_9ec = local_aa0;
        local_a00 = local_a9c;
      }
      else {
        mtx_lock_flags(param_2 + 0x148,0,0,0);
        local_ac0 = local_ab0;
        local_af0 = &local_ac0;
        local_ae8 = 1;
        local_ad8 = 0x20;
        local_ab8 = 0x20;
        local_ad0 = 1;
        local_ac8 = *in_GS_OFFSET;
        local_ae0 = uVar9;
        mtx_unlock_flags(param_2 + 0x148,0,0,0);
        iVar4 = FUN_ffffffff80c46f00(param_2,&local_af0);
        local_9ec = local_aa0;
        local_a00 = local_a9c;
      }
      if ((iVar4 == 0) && (local_aa8 == 0x3c13f4bf)) {
        if (local_aa4 < 2) {
          local_a00 = 0;
        }
        else {
          if (local_aa4 == 2) goto LAB_ffffffff806ffdc6;
          local_40 = CONCAT44(local_a00,local_a98);
        }
        goto LAB_ffffffff806ffe07;
      }
      printf("%s(%d): rv=%d\n","dl_get_sdk_version",0x356,iVar4);
    }
    local_a00 = 0;
    local_9ec = 0;
  }
  else if (*(char *)(param_2 + 0xc81) == '\0') {
    local_a00 = 0;
    local_9ec = *(undefined4 *)(param_2 + 0x5d4);
    local_40 = 0;
  }
  else {
    local_a00 = *(undefined4 *)(param_2 + 0x5d8);
    local_9ec = *(undefined4 *)(param_2 + 0x5d4);
    if (*(int *)(param_2 + 0xcd4) == -1) {
LAB_ffffffff806ffdc6:
      local_40 = 0;
    }
    else {
      local_40 = CONCAT44(local_a00,*(int *)(param_2 + 0xcd4));
    }
  }
LAB_ffffffff806ffe07:
  local_9fc = local_afc;
  local_9f8 = (long)*(int *)(plVar14 + 4);
  local_9f0 = *(undefined4 *)(plVar14 + 0x23);
  local_9e8 = plVar14[0x1d];
  local_9e0 = plVar14[0x1e];
  local_9d8 = plVar14[0x1f];
  local_9d0 = plVar14[0x20];
  local_9c8 = plVar14[0x21];
  local_9c0 = plVar14[0x22];
  iVar4 = *(int *)(plVar14 + 9);
  iVar10 = 8;
  if (iVar4 < 8) {
    iVar10 = iVar4;
  }
  local_8f8 = (ulong)iVar10;
  if (iVar4 != 0) {
    iVar4 = 1;
    uVar11 = 0;
    do {
      lVar6 = plVar14[8];
      lVar3 = uVar11 * 0x18;
      local_9b8[uVar11 * 3] = *(undefined8 *)(lVar6 + 8 + lVar3);
      local_9b8[uVar11 * 3 + 1] = *(undefined8 *)(lVar6 + 0x10 + lVar3);
      local_9a8[uVar11 * 6] = 0;
      uVar12 = *(uint *)(*(long *)(lVar6 + lVar3) + 0xc) & 1;
      local_9a8[uVar11 * 6] = uVar12;
      uVar13 = *(uint *)(*(long *)(lVar6 + lVar3) + 0xc);
      if ((uVar13 & 2) != 0) {
        uVar12 = uVar12 | 2;
        local_9a8[uVar11 * 6] = uVar12;
        uVar13 = *(uint *)(*(long *)(lVar6 + lVar3) + 0xc);
      }
      if ((uVar13 & 4) != 0) {
        local_9a8[uVar11 * 6] = uVar12 | 4;
      }
      local_9a8[uVar11 * 6 + 1] = 0;
      uVar11 = (ulong)iVar4;
      iVar4 = iVar4 + 1;
    } while (uVar11 < local_8f8);
  }
  uVar9 = *(undefined8 *)(param_2 + 1000);
  uVar11 = 0;
  plVar7 = (long *)FUN_ffffffff80d53880(plVar14,0);
  plVar16 = (long *)plVar14[0x1a];
  if (plVar16 != (long *)0x0) {
    uVar11 = 0;
    do {
      if (plVar16 != plVar7) {
        uVar8 = FUN_ffffffff80d538a0(plVar14,plVar16);
        lVar6 = FUN_ffffffff80d537a0(uVar9,uVar8);
        if (lVar6 == 0) {
          uVar8 = 0xffffffffffffffff;
        }
        else {
          uVar8 = *(undefined8 *)(lVar6 + 0x28);
        }
        auStack_8f0[uVar11] = uVar8;
        uVar11 = uVar11 + 1;
      }
      plVar16 = (long *)*plVar16;
    } while ((plVar16 != (long *)0x0) && (uVar11 < 0x80));
  }
  local_4e8 = 0;
  for (puVar1 = (undefined8 *)plVar14[0x1a]; puVar1 != (undefined8 *)0x0;
      puVar1 = (undefined8 *)*puVar1) {
    if (*(short *)((long)puVar1 + 0xe) == 0) {
      local_4e8 = CONCAT11(*(undefined1 *)((long)puVar1 + 0xc),*(undefined1 *)((long)puVar1 + 0xd));
    }
  }
  local_4e6 = 0;
  local_4f0 = uVar11;
  FUN_ffffffff80d53c20(local_4e0,plVar14);
  local_4cc = 0;
  lVar6 = FUN_ffffffff80d53f70(plVar14);
  if (lVar6 == 0) {
    local_4c8[0] = 0;
  }
  else {
    iVar4 = FUN_ffffffff80554e90(lVar6);
    if (iVar4 == 0) {
      uVar9 = FUN_ffffffff80554f20(lVar6);
    }
    else {
      uVar9 = FUN_ffffffff80554ef0();
    }
    strncpy(local_4c8,uVar9,0x80);
    local_449 = 0;
  }
  local_448 = *(undefined4 *)(plVar14 + 0xe);
  if ((param_3 & 1) == 0) {
    strncpy(local_444,uVar5,0x400);
  }
  else {
    strlcpy(local_444,plVar14[1],0x400);
  }
  local_45 = 0;
  sx_xunlock(*(long *)(param_2 + 1000) + 0x70,0,0);
  copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
  iVar4 = copyout(local_a90,param_5,0xa58);
  uVar15 = 0xe;
  if (iVar4 == 0) {
    uVar15 = 0;
  }
LAB_ffffffff80700121:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar15;
}

