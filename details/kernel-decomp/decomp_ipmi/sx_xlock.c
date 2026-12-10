// sx_xlock @ ffffffff80e78f30  (PS5 kernel 14.22, Ghidra decompilation)


int sx_xlock(undefined8 *param_1,uint param_2)

{
  ulong uVar1;
  ulong uVar2;
  ulong uVar3;
  code *pcVar4;
  undefined *puVar5;
  int iVar6;
  int iVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  uint uVar11;
  ulong uVar12;
  int iVar13;
  uint uVar14;
  ulong *in_GS_OFFSET;
  bool bVar15;
  uint local_68;
  int local_64;
  long local_60;
  undefined *local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_64 = 0;
  uVar1 = *in_GS_OFFSET;
  if (*(short *)(uVar1 + 0x114) != 0) goto LAB_ffffffff80e7946e;
  FUN_ffffffff80e78d30("sx_xlock",param_1,1);
  if (param_1[3] == 1) {
    LOCK();
    bVar15 = param_1[3] == 1;
    if (bVar15) {
      param_1[3] = uVar1;
    }
    puVar5 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
    UNLOCK();
    if (!bVar15) goto LAB_ffffffff80e78fef;
    if (DAT_ffffffff81d0b788 != 0) {
      if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                      -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
              -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff82e40ba0,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
      }
      (*(code *)puVar5)(DAT_ffffffff81d0b788,param_1,0,0,0,0);
    }
  }
  else {
LAB_ffffffff80e78fef:
    uVar2 = *in_GS_OFFSET;
    if (*(short *)(uVar2 + 0x114) == 0) {
      local_48 = &DAT_ffffffff82e40ab0;
      local_40 = 0;
      if ((param_1[3] & 0xfffffffffffffff1) == uVar2) {
        *(int *)((long)param_1 + 0xc) = *(int *)((long)param_1 + 0xc) + 1;
        LOCK();
        param_1[3] = param_1[3] | 8;
        UNLOCK();
      }
      else {
        lVar8 = FUN_ffffffff806e71b0(param_1);
        iVar13 = 0;
        param_2 = param_2 & 0x40;
        uVar3 = param_1[3];
        iVar6 = 0;
        if (param_2 != 0) {
          iVar6 = FUN_ffffffff8076acb0(4);
        }
        uVar11 = 0;
        local_68 = 0;
        local_60 = 0;
LAB_ffffffff80e790ba:
        do {
          if (param_1[3] == 1) {
            LOCK();
            bVar15 = param_1[3] == 1;
            if (bVar15) {
              param_1[3] = uVar1;
            }
            UNLOCK();
            if (!bVar15) goto LAB_ffffffff80e790d5;
LAB_ffffffff80e793a7:
            local_64 = 0;
            break;
          }
LAB_ffffffff80e790d5:
          local_40 = CONCAT44(local_40._4_4_ + 1,(undefined4)local_40);
          uVar12 = param_1[3];
          if (uVar11 < 10 && (*(byte *)(param_1 + 1) & 0x10) == 0) {
            uVar11 = uVar11 + 1;
            if ((uVar12 & 1) == 0) {
              uVar12 = uVar12 & 0xfffffffffffffff0;
              if (*(int *)(uVar12 + 0x400) == 4) {
                if ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar2) {
                  while ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar2) {
                    iVar13 = iVar13 + 1;
                    mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
                  }
                }
                if ((param_1[3] & 0xfffffffffffffff0) == uVar12) {
                  uVar14 = 0;
                  do {
                    if ((*(int *)(uVar12 + 0x400) != 4) || (3999 < uVar14)) break;
                    FUN_ffffffff80c41730(&local_48);
                    uVar14 = uVar14 + 1;
                  } while ((param_1[3] & 0xfffffffffffffff0) == uVar12);
                }
                goto LAB_ffffffff80e790ba;
              }
            }
            else if (0xf < uVar12) {
              if ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar2) {
                while ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar2) {
                  iVar13 = iVar13 + 1;
                  mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
                }
              }
              iVar7 = 4000;
              do {
                if (((ulong)param_1[3] < 0x10) || ((param_1[3] & 1) == 0)) {
                  if (iVar7 != 0) goto LAB_ffffffff80e790ba;
                  break;
                }
                local_40 = CONCAT44(local_40._4_4_ + 1,(undefined4)local_40);
                iVar7 = iVar7 + -1;
              } while (iVar7 != 0);
            }
          }
          FUN_ffffffff80e46a70(param_1);
          uVar12 = param_1[3];
          if ((uVar12 == 1) ||
             ((((uVar12 & 1) == 0 && (uVar11 < 10 && (*(byte *)(param_1 + 1) & 0x10) == 0)) &&
              (*(int *)((uVar12 & 0xfffffffffffffff0) + 0x400) == 4)))) {
LAB_ffffffff80e790b2:
            FUN_ffffffff80e46af0(param_1);
            goto LAB_ffffffff80e790ba;
          }
          if (uVar12 == 5) {
            LOCK();
            bVar15 = param_1[3] == 5;
            if (bVar15) {
              param_1[3] = uVar1 | 4;
            }
            UNLOCK();
            if (bVar15) {
              FUN_ffffffff80e46af0(param_1);
              goto LAB_ffffffff80e793a7;
            }
            goto LAB_ffffffff80e790b2;
          }
          if ((uVar12 & 4) == 0) {
            LOCK();
            bVar15 = uVar12 == param_1[3];
            if (bVar15) {
              param_1[3] = uVar12 | 4;
            }
            UNLOCK();
            if (!bVar15) goto LAB_ffffffff80e790b2;
          }
          lVar9 = FUN_ffffffff806e71b0(param_1);
          if ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar2) {
            while ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar2) {
              iVar13 = iVar13 + 1;
              mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
            }
          }
          FUN_ffffffff80e46b20(param_1,0,*param_1,param_2 * 4 + 3,0);
          if (param_2 == 0) {
            local_64 = 0;
            FUN_ffffffff80e46f70(param_1);
          }
          else {
            local_64 = FUN_ffffffff80e47100(param_1);
          }
          lVar10 = FUN_ffffffff806e71b0(param_1);
          local_68 = local_68 + 1;
          local_60 = (local_60 - lVar9) + lVar10;
        } while (local_64 == 0);
        lVar9 = FUN_ffffffff806e71b0(param_1);
        puVar5 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
        uVar11 = (uint)uVar3;
        if (local_60 != 0 && DAT_ffffffff81d0b848 != 0) {
          if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                          -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
                  -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
            FUN_ffffffff80658740
                      (&DAT_ffffffff82e40ac0,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
          }
          (*(code *)puVar5)(DAT_ffffffff81d0b848,param_1,local_60,0,~uVar11 & 1,
                            uVar3 >> 4 & -(ulong)(uVar11 & 1));
        }
        puVar5 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
        if (local_68 < local_40._4_4_ && DAT_ffffffff81d0b8a8 != 0) {
          if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                          -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
                  -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
            FUN_ffffffff80658740
                      (&DAT_ffffffff82e40ae0,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
          }
          (*(code *)puVar5)(DAT_ffffffff81d0b8a8,param_1,lVar9 - (local_60 + lVar8),0,~uVar11 & 1,
                            uVar3 >> 4 & -(ulong)(uVar11 & 1));
        }
        puVar5 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
        if (local_64 == 0 && DAT_ffffffff81d0b788 != 0) {
          if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                          -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
                  -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
            FUN_ffffffff80658740
                      (&DAT_ffffffff82e40b00,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
          }
          (*(code *)puVar5)(DAT_ffffffff81d0b788,param_1,0,0,0,0);
        }
        if (0 < iVar13) {
          do {
            mtx_lock_flags(&DAT_ffffffff83778910,0,0,0);
            iVar13 = iVar13 + -1;
          } while (iVar13 != 0);
        }
        if ((param_2 != 0) && (iVar6 != -1)) {
          FUN_ffffffff8076ada0();
        }
        if (local_64 != 0) goto LAB_ffffffff80e7946e;
      }
    }
  }
  *(short *)(uVar1 + 0x112) = *(short *)(uVar1 + 0x112) + 1;
  local_64 = 0;
LAB_ffffffff80e7946e:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return local_64;
}

