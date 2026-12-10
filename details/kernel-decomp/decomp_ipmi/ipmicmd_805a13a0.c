// ipmicmd_805a13a0 @ ffffffff805a13a0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_805a13a0(long param_1,uint param_2,uint *param_3,undefined4 *param_4)

{
  int *piVar1;
  code *pcVar2;
  bool bVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  long lVar8;
  undefined8 uVar9;
  undefined8 *puVar10;
  undefined4 uVar11;
  uint uVar12;
  uint *puVar13;
  uint *puVar14;
  long *in_GS_OFFSET;
  long local_a0;
  long local_88;
  long local_70;
  long local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_68 = 0;
  local_70 = 0;
  local_58 = 0;
  iVar4 = ipmi_acquire_kid(param_2,0x8004,&local_60,0x7ffffff);
  if (iVar4 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    uVar11 = *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x3c);
    puVar13 = (uint *)(ulong)*(uint *)(*(long *)(local_60 + 0x28) + 0x38);
    FUN_ffffffff80e2b5f0(param_1,0x1704,puVar13,param_2,0xffffffff,*param_3,0,0,&local_58);
    iVar4 = FUN_ffffffff80d2f940();
    pcVar2 = DAT_ffffffff83e369a0;
    if ((iVar4 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff81cde4c0,DAT_ffffffff83e369a0);
      }
      (*pcVar2)(8,2,0x1704,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                (ulong)puVar13 & 0xffff | (ulong)(param_2 << 0x10) | 0xffff00000000,*param_3,0);
    }
    puVar14 = param_3;
    while( true ) {
      while( true ) {
        iVar4 = ipmi_acquire_kid(puVar13,0x8001,&local_68,uVar11);
        LOCK();
        *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
        UNLOCK();
        FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
        if (iVar4 != 0) break;
        FUN_ffffffff80e78f30(local_68 + 0x28,0,0,0);
        FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
        lVar8 = *(long *)(local_60 + 0x28);
        uVar7 = *(uint *)(lVar8 + 0x38);
        if (uVar7 == (uint)puVar13) {
          if (*(long *)(lVar8 + 0x460) == 0) {
            uVar12 = 0xffffffff;
          }
          else {
            uVar12 = *(uint *)(*(long *)(lVar8 + 0x460) + 8);
          }
          uVar7 = *(uint *)(lVar8 + 0x20);
          if ((uVar7 & 0x20000000) == 0) {
            puVar14 = *(uint **)(DAT_ffffffff8277e218 + 0x38);
            goto LAB_ffffffff805a1aa4;
          }
          local_a0 = 0;
          iVar5 = 0;
          bVar3 = false;
          iVar4 = 2;
          local_88 = 0x2120014;
          goto LAB_ffffffff805a1b69;
        }
        uVar11 = *(undefined4 *)(lVar8 + 0x3c);
        FUN_ffffffff80e798b0(lVar8,0,0);
        FUN_ffffffff80e798b0(local_68 + 0x28,0,0);
        FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
        LOCK();
        piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
        iVar4 = *piVar1;
        *piVar1 = *piVar1 + -1;
        UNLOCK();
        if (iVar4 == -0x7fffffff) {
          FUN_ffffffff808c3e40();
        }
        local_68 = 0;
        puVar13 = (uint *)(ulong)uVar7;
      }
      iVar5 = 0;
      FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
      lVar8 = *(long *)(local_60 + 0x28);
      uVar7 = *(uint *)(lVar8 + 0x20);
      if ((uVar7 & 0x20000000) != 0) {
        uVar12 = 0xffffffff;
        local_a0 = 0;
        bVar3 = false;
        iVar4 = 2;
        local_88 = 0x2120015;
        goto LAB_ffffffff805a1b69;
      }
      uVar12 = *(uint *)(lVar8 + 0x38);
      puVar14 = (uint *)(ulong)uVar12;
      if (uVar12 == (uint)puVar13) break;
      uVar11 = *(undefined4 *)(lVar8 + 0x3c);
      FUN_ffffffff80e798b0(lVar8,0,0);
      FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
      LOCK();
      piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar4 = *piVar1;
      *piVar1 = *piVar1 + -1;
      UNLOCK();
      puVar13 = (uint *)(ulong)uVar12;
      if (iVar4 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
        puVar13 = puVar14;
      }
    }
    if (*(long *)(lVar8 + 0x460) == 0) {
      uVar12 = 0xffffffff;
    }
    else {
      uVar12 = *(uint *)(*(long *)(lVar8 + 0x460) + 8);
    }
    local_a0 = 0xa0020320;
    if ((uVar7 & 0x11000000) == 0) {
      bVar3 = false;
      iVar4 = 3;
      local_88 = 0x2120003;
    }
    else {
      if ((uVar7 & 0x10000000) == 0) {
        iVar5 = 0;
        bVar3 = false;
      }
      else {
        for (puVar14 = *(uint **)(DAT_ffffffff8277e218 + 0x38); puVar14 != (uint *)0x0;
            puVar14 = *(uint **)puVar14) {
          if (((((puVar14[5] & 0x500) == 0) && (puVar14[0x13] == *(uint *)(param_1 + 0x9c))) &&
              (puVar14[6] == param_2)) && (puVar14[7] == *(uint *)(local_60 + 0x20))) {
            puVar14[5] = puVar14[5] & 0xfffffafe;
            lVar8 = *(long *)puVar14;
            if (lVar8 == 0) {
              if ((uint *)**(undefined8 **)(puVar14 + 2) != puVar14) {
LAB_ffffffff805a210d:
                FUN_ffffffff80a01050();
                FUN_ffffffff80a017c0
                          (0xffffffff805a210d,puVar14,*(undefined8 **)(puVar14 + 2),
                           **(undefined8 **)(puVar14 + 2));
                puVar10 = *(undefined8 **)(puVar14 + 2);
                uVar9 = 0x70;
                goto LAB_ffffffff805a20bc;
              }
              *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = *(undefined8 **)(puVar14 + 2);
            }
            else {
              if (*(uint **)(lVar8 + 8) != puVar14) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01880
                          (0xffffffff805a21cb,puVar14,*(long *)puVar14,
                           *(undefined8 *)(*(long *)puVar14 + 8),puVar14);
                lVar8 = *(long *)puVar14;
                uVar9 = 0x6c;
                goto LAB_ffffffff805a20fa;
              }
              if ((uint *)**(undefined8 **)(puVar14 + 2) != puVar14) goto LAB_ffffffff805a210d;
              *(undefined8 **)(lVar8 + 8) = *(undefined8 **)(puVar14 + 2);
            }
            iVar5 = 0;
            **(undefined8 **)(puVar14 + 2) = *(undefined8 *)puVar14;
            *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
            lVar8 = *(long *)(local_60 + 0x28);
            if ((*(byte *)(lVar8 + 0x22) & 2) == 0) {
              bVar3 = true;
              goto LAB_ffffffff805a1b61;
            }
            bVar3 = true;
            if (*(int *)(lVar8 + 0x900) != 0) {
              iVar5 = 0;
              *(int *)(lVar8 + 0x900) = *(int *)(lVar8 + 0x900) + -1;
              goto LAB_ffffffff805a1b61;
            }
            iVar4 = 0x16;
            local_88 = 0x212000d;
            goto LAB_ffffffff805a1b69;
          }
        }
LAB_ffffffff805a1b4d:
        iVar5 = 0;
        bVar3 = false;
        puVar14 = (uint *)0x0;
      }
LAB_ffffffff805a1b61:
      local_88 = 0x2120000;
      local_a0 = 0;
      iVar4 = 0;
    }
LAB_ffffffff805a1b69:
    FUN_ffffffff80e798b0(*(undefined8 *)(local_60 + 0x28),0,0);
    if (local_68 != 0) {
      FUN_ffffffff80e798b0(local_68 + 0x28,0,0);
    }
    FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
    LOCK();
    piVar1 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar6 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar6 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    FUN_ffffffff80817330(param_2,0x8004,0);
    if (local_68 != 0) {
      FUN_ffffffff80817330(puVar13,0x8001,0);
    }
  }
  else {
    FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
    uVar12 = 0xffffffff;
    puVar14 = *(uint **)(DAT_ffffffff8277e218 + 0x38);
    if (puVar14 == (uint *)0x0) {
      bVar3 = false;
      puVar14 = (uint *)0x0;
      puVar13 = (uint *)0xffffffff;
    }
    else {
      do {
        if (((puVar14[5] & 0x500) == 0) && (puVar14[0x13] == *(uint *)(param_1 + 0x9c))) {
          puVar14[5] = puVar14[5] & 0xfffffafe;
          lVar8 = *(long *)puVar14;
          if (lVar8 == 0) {
            if ((uint *)**(undefined8 **)(puVar14 + 2) != puVar14) goto LAB_ffffffff805a2091;
            *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = *(undefined8 **)(puVar14 + 2);
          }
          else {
            if (*(uint **)(lVar8 + 8) != puVar14) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01880
                        (0xffffffff805a20cb,puVar14,*(long *)puVar14,
                         *(undefined8 *)(*(long *)puVar14 + 8),puVar14);
              lVar8 = *(long *)puVar14;
              uVar9 = 0x50;
LAB_ffffffff805a20fa:
              FUN_ffffffff80ec8050
                        (uVar9,
                         "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                         ,puVar14,lVar8,*(undefined8 *)(lVar8 + 8),puVar14);
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
            if ((uint *)**(undefined8 **)(puVar14 + 2) != puVar14) {
LAB_ffffffff805a2091:
              FUN_ffffffff80a01050();
              FUN_ffffffff80a017c0
                        (0xffffffff805a2091,puVar14,*(undefined8 **)(puVar14 + 2),
                         **(undefined8 **)(puVar14 + 2));
              puVar10 = *(undefined8 **)(puVar14 + 2);
              uVar9 = 0x54;
LAB_ffffffff805a20bc:
              FUN_ffffffff80ec8050
                        (uVar9,
                         "Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                         puVar14,puVar10,*puVar10);
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
            *(undefined8 **)(lVar8 + 8) = *(undefined8 **)(puVar14 + 2);
          }
          **(undefined8 **)(puVar14 + 2) = *(undefined8 *)puVar14;
          *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
          puVar13 = (uint *)(ulong)puVar14[0x12];
          uVar12 = puVar14[0x18];
          bVar3 = true;
          goto LAB_ffffffff805a18c3;
        }
        puVar14 = *(uint **)puVar14;
      } while (puVar14 != (uint *)0x0);
      puVar14 = (uint *)0x0;
      bVar3 = false;
      puVar13 = (uint *)0xffffffff;
    }
LAB_ffffffff805a18c3:
    FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
    FUN_ffffffff80e2b5f0(param_1,0x1704,puVar13,param_2,uVar12,*param_3,1,0,&local_58);
    iVar5 = FUN_ffffffff80d2f940();
    pcVar2 = DAT_ffffffff83e369a0;
    if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff81cde4a0,DAT_ffffffff83e369a0);
      }
      (*pcVar2)(8,2,0x1704,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                (ulong)puVar13 & 0xffff | CONCAT44(uVar12,param_2 << 0x10) & 0xffffffffffff,
                (ulong)*param_3 + 0x100000000,0);
    }
    local_88 = 0x2120000;
    if (uVar12 == 0xffffffff) {
      uVar12 = 0xffffffff;
      local_a0 = 0;
      goto LAB_ffffffff805a1c32;
    }
    iVar6 = ipmi_acquire_kid(uVar12,0x8002,&local_70,0x3ffffff);
    iVar5 = 0;
    if (iVar6 != 0) {
      local_a0 = 0;
      local_88 = 0x2120000;
      goto LAB_ffffffff805a1c32;
    }
    FUN_ffffffff80e78f30(*(undefined8 *)(local_70 + 0x28),0,0,0);
    lVar8 = *(long *)(local_70 + 0x28);
    if ((*(byte *)(lVar8 + 0x22) & 2) != 0) {
      if (*(int *)(lVar8 + 0x900) == 0) {
        local_a0 = 0xa0020320;
        FUN_ffffffff80e798b0(lVar8,0,0);
        FUN_ffffffff80817330(uVar12,0x8002,0);
        local_88 = 0x212000a;
        goto LAB_ffffffff805a1c32;
      }
      iVar6 = *(int *)(lVar8 + 0x900) + -1;
      *(int *)(lVar8 + 0x900) = iVar6;
      lVar8 = *(long *)(local_70 + 0x28);
      if ((iVar6 == 0) && ((*(uint *)(lVar8 + 0x20) & 0x300) != 0)) {
        iVar5 = (*(uint *)(lVar8 + 0x20) >> 5 & 0x10) + 0x50;
      }
    }
    local_a0 = 0;
    FUN_ffffffff80e798b0(lVar8,0,0);
    FUN_ffffffff80817330(uVar12,0x8002,0);
    local_88 = 0x2120000;
  }
  if (iVar5 != 0) {
    lVar8 = FUN_ffffffff80d917c0();
    *(int *)(lVar8 + 0x10) = iVar5;
    *(uint *)(lVar8 + 0x18) = uVar12;
    iVar5 = FUN_ffffffff80d922b0(puVar13,lVar8,0x3ffffff);
    if (iVar5 != 0) {
      FUN_ffffffff80d917a0(lVar8);
    }
  }
LAB_ffffffff805a1c32:
  if (bVar3) {
    lVar8 = *(long *)(puVar14 + 0x1c);
    if (lVar8 != 0) {
      uVar9 = FUN_ffffffff805a7cc0(lVar8);
      FUN_ffffffff805a7b90(lVar8,uVar9);
      FUN_ffffffff805a7920(*(undefined8 *)(puVar14 + 0x1c));
      uma_zfree(DAT_ffffffff8277e230,*(undefined8 *)(puVar14 + 0x1c),0);
      puVar14[0x1c] = 0;
      puVar14[0x1d] = 0;
    }
    uma_zfree(DAT_ffffffff8277e228,puVar14,0);
  }
  uVar7 = iVar4 + 0x80020000;
  if (iVar4 == 0) {
    *param_4 = 0;
    uVar7 = 0;
  }
  FUN_ffffffff80e2b5f0(param_1,0x1705,puVar13,param_2,uVar12,uVar7,local_88,0,&local_58);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar2 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cde4e0,DAT_ffffffff83e369a0);
    }
    (*pcVar2)(8,2,0x1705,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              CONCAT44(uVar12,(uint)puVar13 & 0xffff | param_2 << 0x10) & 0xffffffffffff,
              (ulong)uVar7 | local_88 << 0x20,0);
  }
  if ((local_a0 != 0) &&
     (lVar8 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar8 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar8 + 0x9c),lVar8 + 0x294,local_a0,local_88,0);
    FUN_ffffffff80eccfe0(lVar8,local_a0);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar4;
LAB_ffffffff805a1aa4:
  if (puVar14 == (uint *)0x0) goto LAB_ffffffff805a1b4d;
  if ((((puVar14[5] & 0x500) == 0) && (puVar14[0x13] == *(uint *)(param_1 + 0x9c))) &&
     ((puVar14[6] == param_2 && (puVar14[7] == *(uint *)(local_60 + 0x20))))) {
    bVar3 = false;
    iVar5 = 0;
    if ((uVar7 & 0x2000000) == 0) {
      puVar14[5] = puVar14[5] & 0xfffffafe;
      lVar8 = *(long *)puVar14;
      if (lVar8 == 0) {
        if ((uint *)**(undefined8 **)(puVar14 + 2) != puVar14) {
LAB_ffffffff805a21ff:
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0
                    (0xffffffff805a21ff,puVar14,*(undefined8 **)(puVar14 + 2),
                     **(undefined8 **)(puVar14 + 2));
          puVar10 = *(undefined8 **)(puVar14 + 2);
          uVar9 = 0x5c;
          goto LAB_ffffffff805a20bc;
        }
        *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = *(undefined8 **)(puVar14 + 2);
      }
      else {
        if (*(uint **)(lVar8 + 8) != puVar14) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a01880
                    (0xffffffff805a2273,puVar14,*(long *)puVar14,
                     *(undefined8 *)(*(long *)puVar14 + 8),puVar14);
          lVar8 = *(long *)puVar14;
          uVar9 = 0x58;
          goto LAB_ffffffff805a20fa;
        }
        if ((uint *)**(undefined8 **)(puVar14 + 2) != puVar14) goto LAB_ffffffff805a21ff;
        *(undefined8 **)(lVar8 + 8) = *(undefined8 **)(puVar14 + 2);
      }
      bVar3 = true;
      **(undefined8 **)(puVar14 + 2) = *(undefined8 *)puVar14;
      *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
      lVar8 = *(long *)(local_60 + 0x28);
      uVar7 = *(uint *)(lVar8 + 0x20);
    }
    if ((uVar7 & 0x20000) != 0) {
      iVar4 = *(int *)(lVar8 + 0x900);
      if (iVar4 == 0) {
        local_a0 = 0xa0020320;
        iVar5 = 0;
        iVar4 = 0x16;
        local_88 = 0x212000b;
        goto LAB_ffffffff805a1b69;
      }
      iVar5 = 0;
      *(int *)(lVar8 + 0x900) = iVar4 + -1;
      lVar8 = *(long *)(local_60 + 0x28);
      uVar7 = *(uint *)(lVar8 + 0x20);
      if ((iVar4 == 1) && ((uVar7 & 0x300) != 0)) {
        iVar5 = (uVar7 >> 5 & 0x10) + 0x50;
      }
    }
    if ((uVar7 & 0x12000000) == 0) {
      FUN_ffffffff80a01050();
      FUN_ffffffff80a01710
                (0xffffffff805a213a,(long)(int)param_2,
                 *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20));
      uVar9 = 0x68;
    }
    else {
      if (*(int *)(lVar8 + 0x4c) != *(int *)(param_1 + 0x9c)) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a01880
                  (0xffffffff805a2171,(long)*(int *)(param_1 + 0x9c),(long)(int)param_2,
                   (long)*(int *)(*(long *)(local_60 + 0x28) + 0x4c),(long)*(int *)(param_1 + 0x9c))
        ;
        FUN_ffffffff80ec8050
                  (0x60,
                   "[0x%08x] syscallSendConnectRes(0x%08x), Server.serverDispatchInfo.tid(0x%08x) != td->td_tid(0x%08x)\n"
                   ,*(undefined4 *)(param_1 + 0x9c),param_2,
                   *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x4c),
                   *(undefined4 *)(param_1 + 0x9c));
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      if ((uVar7 & 0x10000000) == 0) {
        puVar14[0x19] = *param_3;
        uVar7 = puVar14[5];
        if ((*(byte *)(*(long *)(local_60 + 0x28) + 0x22) & 2) == 0) {
          uVar7 = uVar7 | 0x200;
          puVar14[5] = uVar7;
        }
        puVar14[5] = uVar7 | 0x100;
        FUN_ffffffff8074b500(*(undefined8 *)(local_60 + 0x28));
        FUN_ffffffff80e329f0(puVar14);
        goto LAB_ffffffff805a1b61;
      }
      if ((uVar7 & 0x10000) != 0) {
        FUN_ffffffff8074b520(local_68);
        *(int *)(local_68 + 0x70) = *(int *)(local_68 + 0x70) + -1;
        lVar8 = *(long *)(local_60 + 0x28);
        uVar7 = *(uint *)(lVar8 + 0x20);
        if ((uVar7 & 0x40) != 0) {
          FUN_ffffffff80e329f0();
          lVar8 = *(long *)(local_60 + 0x28);
          uVar7 = *(uint *)(lVar8 + 0x20);
        }
        *(uint *)(lVar8 + 0x20) = uVar7 & 0xffffff | 0x1000000;
        FUN_ffffffff8074bda0(*(undefined8 *)(local_60 + 0x28));
        goto LAB_ffffffff805a1b61;
      }
      FUN_ffffffff80a01050();
      FUN_ffffffff80a01710
                (0xffffffff805a222f,(long)(int)param_2,
                 *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20));
      uVar9 = 100;
    }
    FUN_ffffffff80ec8050
              (uVar9,"syscallSendConnectRes(0x%08x), unexpected connection status(0x%08x)",param_2,
               *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20));
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  puVar14 = *(uint **)puVar14;
  goto LAB_ffffffff805a1aa4;
}

