// ipmicmd_804a24e0 @ ffffffff804a24e0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_804a24e0(undefined8 param_1,int param_2,undefined4 *param_3)

{
  int *piVar1;
  code *pcVar2;
  bool bVar3;
  bool bVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  long lVar8;
  long lVar9;
  undefined8 uVar10;
  uint uVar11;
  undefined8 *puVar12;
  uint uVar13;
  uint *puVar14;
  uint uVar15;
  int iVar16;
  undefined4 uVar17;
  long *in_GS_OFFSET;
  int local_188;
  int local_184;
  int local_180;
  int local_17c;
  long *local_178;
  int local_16c;
  long local_168;
  long local_160;
  undefined8 local_158;
  undefined8 local_150;
  undefined8 local_148;
  undefined8 local_140;
  undefined8 local_138;
  undefined8 local_130;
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
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_98 = 0xffffffffffffffff;
  local_90 = 0xffffffffffffffff;
  local_88 = 0xffffffffffffffff;
  local_80 = 0xffffffffffffffff;
  local_78 = 0xffffffffffffffff;
  local_70 = 0xffffffffffffffff;
  local_68 = 0xffffffffffffffff;
  local_d8 = 0xffffffffffffffff;
  local_d0 = 0xffffffffffffffff;
  local_c8 = 0xffffffffffffffff;
  local_c0 = 0xffffffffffffffff;
  local_b8 = 0xffffffffffffffff;
  local_b0 = 0xffffffffffffffff;
  local_a8 = 0xffffffffffffffff;
  local_158 = 0xffffffffffffffff;
  local_150 = 0xffffffffffffffff;
  local_148 = 0xffffffffffffffff;
  local_140 = 0xffffffffffffffff;
  local_138 = 0xffffffffffffffff;
  local_130 = 0xffffffffffffffff;
  local_128 = 0xffffffffffffffff;
  local_120 = 0xffffffffffffffff;
  local_118 = 0xffffffffffffffff;
  local_110 = 0xffffffffffffffff;
  local_108 = 0xffffffffffffffff;
  local_100 = 0xffffffffffffffff;
  local_f8 = 0xffffffffffffffff;
  local_f0 = 0xffffffffffffffff;
  local_e8 = 0xffffffffffffffff;
  local_160 = 0;
  local_168 = 0;
  local_58 = 0;
  local_60 = 0xffffffffffffffff;
  local_a0 = 0xffffffffffffffff;
  local_e0 = 0xffffffffffffffff;
  iVar6 = ipmi_acquire_kid(param_2,0x8004,&local_160,0x3ffffff);
  if (iVar6 != 0) {
    uVar15 = 0xffffffff;
    iVar16 = iVar6 + -0x7ffe0000;
    goto LAB_ffffffff804a3572;
  }
  FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_160 + 0x18),0x20);
  FUN_ffffffff80e2b5f0(param_1,0x271d,0xffffffff,param_2,0xffffffff,0,0,0,&local_58);
  iVar6 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar6 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd2dc0,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x271d,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)(uint)(param_2 << 0x10) + 0xffff0000ffff,0,0);
  }
  lVar8 = FUN_ffffffff80d917c0();
  uVar17 = *(undefined4 *)(*(long *)(local_160 + 0x28) + 0x3c);
  uVar15 = *(uint *)(*(long *)(local_160 + 0x28) + 0x38);
LAB_ffffffff804a27ae:
  while( true ) {
    iVar6 = ipmi_acquire_kid(uVar15,0x8001,&local_168,uVar17);
    LOCK();
    *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
    UNLOCK();
    FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
    if (iVar6 != 0) break;
    FUN_ffffffff80e78f30(local_168 + 0x28,0,0,0);
    FUN_ffffffff80e78f30(*(undefined8 *)(local_160 + 0x28),0,0,0);
    lVar9 = *(long *)(local_160 + 0x28);
    uVar11 = *(uint *)(lVar9 + 0x38);
    if (uVar11 == uVar15) {
      uVar11 = *(uint *)(lVar9 + 0x20);
      if ((uVar11 & 0x10000000) != 0) {
        bVar4 = true;
        if ((uVar11 & 0x40) != 0) {
          *(uint *)(lVar9 + 0x20) = uVar11 | 0x80;
          FUN_ffffffff80e329f0(*(undefined8 *)(local_160 + 0x28));
        }
        local_184 = -1;
        local_17c = -1;
        goto LAB_ffffffff804a2ed6;
      }
      if ((uVar11 & 0x2000000) != 0) {
        local_178 = *(long **)(DAT_ffffffff8277e218 + 0x38);
        if (local_178 == (long *)0x0) goto LAB_ffffffff804a2fbf;
        goto LAB_ffffffff804a2f3c;
      }
      uVar11 = uVar11 & 0xedff0004;
      if (uVar11 == 0x8020004) {
        local_17c = *(int *)(lVar9 + 0x1a8);
        local_184 = *(int *)(local_168 + 0x78);
        FUN_ffffffff8074b520();
        bVar4 = false;
        *(undefined1 *)(*(long *)(local_160 + 0x28) + 0x23) = 0x10;
        *(undefined4 *)(lVar8 + 0x10) = 0x30;
        *(undefined4 *)(lVar8 + 0x18) =
             *(undefined4 *)(*(long *)(*(long *)(local_160 + 0x28) + 0x460) + 8);
LAB_ffffffff804a2ed6:
        local_188 = -1;
        iVar16 = 0;
        local_180 = 0;
        local_16c = 0;
      }
      else {
        if (uVar11 == 0x8010004) {
          local_17c = *(int *)(lVar9 + 0x1a8);
          bVar4 = true;
          local_184 = -1;
          FUN_ffffffff8074b520(local_168);
          *(int *)(local_168 + 0x70) = *(int *)(local_168 + 0x70) + -1;
          FUN_ffffffff8074bda0(*(undefined8 *)(local_160 + 0x28));
          *(undefined1 *)(*(long *)(local_160 + 0x28) + 0x23) = 1;
          goto LAB_ffffffff804a2ed6;
        }
        local_184 = -1;
        if (uVar11 != 0x4020004) {
          bVar4 = true;
          iVar6 = 3;
          iVar16 = 0;
          local_188 = -1;
          local_17c = -1;
          local_180 = 0;
          local_16c = 0;
          bVar5 = false;
          local_178 = (long *)0x0;
          goto LAB_ffffffff804a324d;
        }
        local_188 = *(int *)(lVar9 + 0x470);
        bVar4 = false;
        local_98 = CONCAT44(*(undefined4 *)(lVar9 + 0x490),*(undefined4 *)(lVar9 + 0x478));
        local_90 = CONCAT44(*(undefined4 *)(lVar9 + 0x4c0),*(undefined4 *)(lVar9 + 0x4a8));
        local_88 = CONCAT44(*(undefined4 *)(lVar9 + 0x4f0),*(undefined4 *)(lVar9 + 0x4d8));
        local_80 = CONCAT44(*(undefined4 *)(lVar9 + 0x520),*(undefined4 *)(lVar9 + 0x508));
        local_78 = CONCAT44(*(undefined4 *)(lVar9 + 0x550),*(undefined4 *)(lVar9 + 0x538));
        local_70 = CONCAT44(*(undefined4 *)(lVar9 + 0x580),*(undefined4 *)(lVar9 + 0x568));
        local_68 = CONCAT44(*(undefined4 *)(lVar9 + 0x5b0),*(undefined4 *)(lVar9 + 0x598));
        local_60 = CONCAT44(*(undefined4 *)(lVar9 + 0x5e0),*(undefined4 *)(lVar9 + 0x5c8));
        iVar16 = *(int *)(lVar9 + 0x58);
        local_d8 = CONCAT44(*(undefined4 *)(lVar9 + 0x620),*(undefined4 *)(lVar9 + 0x5f8));
        local_d0 = CONCAT44(*(undefined4 *)(lVar9 + 0x670),*(undefined4 *)(lVar9 + 0x648));
        local_c8 = CONCAT44(*(undefined4 *)(lVar9 + 0x6c0),*(undefined4 *)(lVar9 + 0x698));
        local_c0 = CONCAT44(*(undefined4 *)(lVar9 + 0x710),*(undefined4 *)(lVar9 + 0x6e8));
        local_b8 = CONCAT44(*(undefined4 *)(lVar9 + 0x760),*(undefined4 *)(lVar9 + 0x738));
        local_b0 = CONCAT44(*(undefined4 *)(lVar9 + 0x7b0),*(undefined4 *)(lVar9 + 0x788));
        local_a8 = CONCAT44(*(undefined4 *)(lVar9 + 0x800),*(undefined4 *)(lVar9 + 0x7d8));
        local_a0 = CONCAT44(*(undefined4 *)(lVar9 + 0x850),*(undefined4 *)(lVar9 + 0x828));
        local_180 = *(int *)(lVar9 + 0x70);
        local_158 = *(undefined8 *)(lVar9 + 0x878);
        local_150 = *(undefined8 *)(lVar9 + 0x880);
        local_148 = *(undefined8 *)(lVar9 + 0x888);
        local_140 = *(undefined8 *)(lVar9 + 0x890);
        local_138 = *(undefined8 *)(lVar9 + 0x898);
        local_130 = *(undefined8 *)(lVar9 + 0x8a0);
        local_128 = *(undefined8 *)(lVar9 + 0x8a8);
        local_120 = *(undefined8 *)(lVar9 + 0x8b0);
        local_118 = *(undefined8 *)(lVar9 + 0x8b8);
        local_110 = *(undefined8 *)(lVar9 + 0x8c0);
        local_108 = *(undefined8 *)(lVar9 + 0x8c8);
        local_100 = *(undefined8 *)(lVar9 + 0x8d0);
        local_f8 = *(undefined8 *)(lVar9 + 0x8d8);
        local_f0 = *(undefined8 *)(lVar9 + 0x8e0);
        local_e8 = *(undefined8 *)(lVar9 + 0x8e8);
        local_e0 = *(undefined8 *)(lVar9 + 0x8f0);
        local_16c = *(int *)(lVar9 + 0x88);
        FUN_ffffffff809ce860(lVar9,0,1);
        FUN_ffffffff80caf680(*(undefined8 *)(local_160 + 0x28));
        FUN_ffffffff8074b520(local_168,*(undefined8 *)(local_160 + 0x28));
        local_17c = -1;
        *(undefined1 *)(*(long *)(local_160 + 0x28) + 0x23) = 0x10;
        *(undefined4 *)(lVar8 + 0x10) = 0x30;
        *(undefined4 *)(lVar8 + 0x18) =
             *(undefined4 *)(*(long *)(*(long *)(local_160 + 0x28) + 0x460) + 8);
      }
      bVar5 = false;
      local_178 = (long *)0x0;
      goto LAB_ffffffff804a324a;
    }
    uVar17 = *(undefined4 *)(lVar9 + 0x3c);
    FUN_ffffffff80e798b0(lVar9,0,0);
    FUN_ffffffff80e798b0(local_168 + 0x28,0,0);
    FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
    LOCK();
    piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar6 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar6 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    local_168 = 0;
    uVar15 = uVar11;
  }
  FUN_ffffffff80e78f30(*(undefined8 *)(local_160 + 0x28),0,0,0);
  lVar9 = *(long *)(local_160 + 0x28);
  uVar11 = *(uint *)(lVar9 + 0x38);
  if (uVar11 != uVar15) {
    uVar17 = *(undefined4 *)(lVar9 + 0x3c);
    FUN_ffffffff80e798b0(lVar9,0,0);
    FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
    LOCK();
    piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar6 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    uVar15 = uVar11;
    if (iVar6 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    goto LAB_ffffffff804a27ae;
  }
  uVar11 = *(uint *)(lVar9 + 0x20);
  puVar14 = (uint *)(lVar9 + 0x20);
  if ((uVar11 & 4) != 0) {
    do {
      *puVar14 = uVar11 | 8;
      FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
      FUN_ffffffff80e322f0
                (*(undefined8 *)(local_160 + 0x28),*(undefined8 *)(local_160 + 0x28),0x2000,"IpmTCn"
                 ,DAT_ffffffff83b603d0,0,0x100);
      FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
      FUN_ffffffff80e78f30(*(undefined8 *)(local_160 + 0x28),0,0,0);
      puVar14 = (uint *)(*(long *)(local_160 + 0x28) + 0x20);
      *puVar14 = *puVar14 & 0xfffffff7;
      uVar11 = *(uint *)(*(long *)(local_160 + 0x28) + 0x20);
      puVar14 = (uint *)(*(long *)(local_160 + 0x28) + 0x20);
    } while ((uVar11 & 4) != 0);
  }
  if ((uVar11 & 0xffff0000) == 0x2010000) {
    bVar5 = false;
    local_178 = *(long **)(DAT_ffffffff8277e218 + 0x38);
    if (local_178 == (long *)0x0) {
      local_178 = (long *)0x0;
    }
    else {
      do {
        if (((int)local_178[3] == *(int *)(local_160 + 8)) &&
           (*(int *)((long)local_178 + 0x1c) == *(int *)(local_160 + 0x20))) {
          if ((*(int *)((long)local_178 + 0x4c) != -1) &&
             ((*(byte *)((long)local_178 + 0x15) & 5) == 0)) {
            FUN_ffffffff80e329f0();
            goto LAB_ffffffff804a3457;
          }
          FUN_ffffffff80e329f0();
          *(byte *)((long)local_178 + 0x14) = *(byte *)((long)local_178 + 0x14) & 0xfe;
          lVar9 = *local_178;
          if (lVar9 == 0) {
            if (*(long **)local_178[1] != local_178) {
LAB_ffffffff804a36b1:
              FUN_ffffffff80a01050();
              FUN_ffffffff80a017c0
                        (0xffffffff804a36b1,local_178,(undefined8 *)local_178[1],
                         *(undefined8 *)local_178[1]);
              puVar12 = (undefined8 *)local_178[1];
              uVar10 = 0x48;
              goto LAB_ffffffff804a373e;
            }
            *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)local_178[1];
          }
          else {
            if (*(long **)(lVar9 + 8) != local_178) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01880
                        (0xffffffff804a36e1,local_178,*local_178,*(undefined8 *)(*local_178 + 8),
                         local_178);
              lVar8 = *local_178;
              uVar10 = 0x44;
              goto LAB_ffffffff804a377a;
            }
            if (*(long **)local_178[1] != local_178) goto LAB_ffffffff804a36b1;
            *(undefined8 **)(lVar9 + 8) = (undefined8 *)local_178[1];
          }
          bVar5 = true;
          *(long *)local_178[1] = *local_178;
          *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
          goto LAB_ffffffff804a3457;
        }
        local_178 = (long *)*local_178;
      } while (local_178 != (long *)0x0);
      local_178 = (long *)0x0;
      bVar5 = false;
    }
LAB_ffffffff804a3457:
    FUN_ffffffff8074bda0(*(undefined8 *)(local_160 + 0x28));
    *(undefined1 *)(*(long *)(local_160 + 0x28) + 0x23) = 1;
  }
  else {
    if ((uVar11 & 0xffff0000) == 0x10020000) {
      if ((uVar11 & 0x40) != 0) {
        *puVar14 = uVar11 | 0x80;
        FUN_ffffffff80e329f0(*(undefined8 *)(local_160 + 0x28));
      }
    }
    else {
      iVar6 = 3;
    }
    bVar5 = false;
    local_178 = (long *)0x0;
  }
  FUN_ffffffff80e798b0(*(undefined8 *)(local_160 + 0x28),0,0);
  FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
  LOCK();
  piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
  iVar16 = *piVar1;
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (iVar16 == -0x7fffffff) {
    FUN_ffffffff808c3e40();
  }
  FUN_ffffffff80817330(param_2,0x8004,0);
  goto LAB_ffffffff804a34cf;
  while (local_178 = (long *)*local_178, local_178 != (long *)0x0) {
LAB_ffffffff804a2f3c:
    if (((int)local_178[3] == *(int *)(local_160 + 8)) &&
       (*(int *)((long)local_178 + 0x1c) == *(int *)(local_160 + 0x20))) {
      if ((*(int *)((long)local_178 + 0x4c) != -1) && ((*(byte *)((long)local_178 + 0x15) & 5) == 0)
         ) {
        FUN_ffffffff80e329f0();
        goto LAB_ffffffff804a2fca;
      }
      FUN_ffffffff80e329f0();
      *(byte *)((long)local_178 + 0x14) = *(byte *)((long)local_178 + 0x14) & 0xfe;
      lVar9 = *local_178;
      if (lVar9 == 0) {
        if (*(long **)local_178[1] != local_178) goto LAB_ffffffff804a3713;
        *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)local_178[1];
      }
      else {
        if (*(long **)(lVar9 + 8) != local_178) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a01880
                    (0xffffffff804a374d,local_178,*local_178,*(undefined8 *)(*local_178 + 8),
                     local_178);
          lVar8 = *local_178;
          uVar10 = 0x3c;
LAB_ffffffff804a377a:
          FUN_ffffffff80ec8050
                    (uVar10,
                     "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                     ,local_178,lVar8,*(undefined8 *)(lVar8 + 8),local_178);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        if (*(long **)local_178[1] != local_178) {
LAB_ffffffff804a3713:
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0
                    (0xffffffff804a3713,local_178,(undefined8 *)local_178[1],
                     *(undefined8 *)local_178[1]);
          puVar12 = (undefined8 *)local_178[1];
          uVar10 = 0x40;
LAB_ffffffff804a373e:
          FUN_ffffffff80ec8050
                    (uVar10,"Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                     local_178,puVar12,*puVar12);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        *(undefined8 **)(lVar9 + 8) = (undefined8 *)local_178[1];
      }
      *(long *)local_178[1] = *local_178;
      *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
      bVar5 = true;
      bVar3 = false;
      goto LAB_ffffffff804a2fd7;
    }
  }
LAB_ffffffff804a2fbf:
  local_178 = (long *)0x0;
LAB_ffffffff804a2fca:
  bVar3 = true;
  bVar5 = false;
LAB_ffffffff804a2fd7:
  uVar11 = *(uint *)(*(long *)(local_160 + 0x28) + 0x20);
  uVar13 = uVar11 & 0xffff0004;
  if (uVar13 == 0x2020004) {
    FUN_ffffffff8074b520(local_168);
    bVar4 = false;
    *(undefined1 *)(*(long *)(local_160 + 0x28) + 0x23) = 0x10;
    *(undefined4 *)(lVar8 + 0x10) = 0x30;
    *(undefined4 *)(lVar8 + 0x18) =
         *(undefined4 *)(*(long *)(*(long *)(local_160 + 0x28) + 0x460) + 8);
LAB_ffffffff804a3236:
    local_17c = -1;
    local_184 = -1;
    local_188 = -1;
    iVar16 = 0;
    local_180 = 0;
    local_16c = 0;
  }
  else {
    bVar4 = true;
    if (uVar13 != 0x2010004) goto LAB_ffffffff804a3236;
    local_188 = -1;
    if (!bVar3) {
      FUN_ffffffff8074b520(local_168);
      *(int *)(local_168 + 0x70) = *(int *)(local_168 + 0x70) + -1;
      FUN_ffffffff8074bda0(*(undefined8 *)(local_160 + 0x28));
      *(undefined1 *)(*(long *)(local_160 + 0x28) + 0x23) = 1;
      bVar5 = true;
      goto LAB_ffffffff804a3236;
    }
    iVar16 = 0;
    local_184 = -1;
    local_17c = -1;
    local_180 = 0;
    local_16c = 0;
    bVar5 = false;
    *(uint *)(*(long *)(local_160 + 0x28) + 0x20) = uVar11 & 0x1ffff | 0x10000000;
  }
LAB_ffffffff804a324a:
  iVar6 = 0;
LAB_ffffffff804a324d:
  FUN_ffffffff80e798b0(*(undefined8 *)(local_160 + 0x28),0,0);
  FUN_ffffffff80e798b0(local_168 + 0x28,0,0);
  if (!bVar4) {
    FUN_ffffffff80d923c0(local_168,lVar8);
    lVar8 = 0;
  }
  FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
  LOCK();
  piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
  iVar7 = *piVar1;
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (iVar7 == -0x7fffffff) {
    FUN_ffffffff808c3e40();
  }
  if ((((bVar5) && ((int)local_178[9] != -1)) && ((*(byte *)((long)local_178 + 0x15) & 4) == 0)) &&
     ((*(int *)((long)local_178 + 0x4c) == -1 &&
      (lVar9 = FUN_ffffffff80d92440(local_168,(int)local_178[2]), lVar9 != 0)))) {
    FUN_ffffffff80d917a0(lVar9);
  }
  FUN_ffffffff80817330(uVar15,0x8001,0);
  FUN_ffffffff80817330(param_2,0x8004,0);
  if (local_184 != -1) {
    FUN_ffffffff805aa200(local_184,param_2,uVar17);
  }
  if (local_188 != -1) {
    FUN_ffffffff805a9ed0(local_188,uVar17);
  }
  if (iVar16 != 0) {
    iVar7 = 0;
    do {
      FUN_ffffffff805a9ed0(*(undefined4 *)((long)&local_98 + (long)iVar7 * 4),uVar17);
      iVar7 = iVar7 + 1;
    } while (iVar16 != iVar7);
  }
  if (local_180 != 0) {
    iVar16 = 0;
    do {
      FUN_ffffffff805a9ed0(*(undefined4 *)((long)&local_d8 + (long)iVar16 * 4),uVar17);
      iVar16 = iVar16 + 1;
    } while (local_180 != iVar16);
  }
  if (local_16c != 0) {
    iVar16 = 0;
    do {
      FUN_ffffffff805aa200(*(undefined4 *)((long)&local_158 + (long)iVar16 * 4),param_2,uVar17);
      iVar16 = iVar16 + 1;
    } while (local_16c != iVar16);
  }
  if (local_17c != -1) {
    FUN_ffffffff805a9ed0(local_17c,0x3ffffff);
  }
LAB_ffffffff804a34cf:
  if (bVar5) {
    lVar9 = local_178[0xe];
    if (lVar9 != 0) {
      uVar10 = FUN_ffffffff805a7cc0(lVar9);
      FUN_ffffffff805a7b90(lVar9,uVar10);
      FUN_ffffffff805a7920(local_178[0xe]);
      uma_zfree(DAT_ffffffff8277e230,local_178[0xe],0);
      local_178[0xe] = 0;
    }
    uma_zfree(DAT_ffffffff8277e228,local_178,0);
  }
  if (lVar8 != 0) {
    FUN_ffffffff80d917a0(lVar8);
  }
  if (iVar6 == 0) {
    iVar6 = 0;
    iVar16 = 0;
    *param_3 = 0;
  }
  else {
    iVar16 = iVar6 + -0x7ffe0000;
  }
LAB_ffffffff804a3572:
  FUN_ffffffff80e2b5f0(param_1,0x271e,uVar15,param_2,0xffffffff,iVar16,0,0,&local_58);
  iVar7 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cd2de0,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x271e,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (ulong)(uVar15 & 0xffff | param_2 << 0x10) | 0xffff00000000,iVar16,0);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar6;
}

