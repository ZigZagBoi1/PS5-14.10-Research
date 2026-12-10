// sx_slock @ ffffffff80e78770  (PS5 kernel 14.22, Ghidra decompilation)


int sx_slock(undefined8 *param_1,uint param_2)

{
  short *psVar1;
  uint uVar2;
  ulong uVar3;
  ulong uVar4;
  ulong uVar5;
  code *pcVar6;
  undefined *puVar7;
  int iVar8;
  int iVar9;
  long lVar10;
  ulong uVar11;
  long lVar12;
  long lVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  ulong *in_GS_OFFSET;
  bool bVar17;
  long local_58;
  undefined *local_48;
  undefined8 local_40;
  long local_38;
  
  iVar9 = 0;
  local_38 = __stack_chk_guard;
  uVar3 = *in_GS_OFFSET;
  if (*(short *)(uVar3 + 0x114) != 0) goto LAB_ffffffff80e78b8e;
  FUN_ffffffff80e78d30("sx_slock",param_1,1);
  uVar4 = param_1[3];
  if ((uVar4 & 1) == 0) {
LAB_ffffffff80e78833:
    uVar4 = *in_GS_OFFSET;
    if (*(short *)(uVar4 + 0x114) == 0) {
      local_48 = &DAT_ffffffff82e40ab0;
      local_40 = 0;
      uVar5 = param_1[3];
      lVar10 = FUN_ffffffff806e71b0(param_1);
      iVar14 = 0;
      param_2 = param_2 & 0x40;
      iVar8 = 0;
      if (param_2 != 0) {
        iVar8 = FUN_ffffffff8076acb0(4);
      }
      uVar16 = 0;
      uVar2 = 0;
      local_58 = 0;
LAB_ffffffff80e788c0:
      do {
        local_40 = CONCAT44(local_40._4_4_ + 1,(undefined4)local_40);
        uVar11 = param_1[3];
        if ((uVar11 & 1) == 0) {
          if (((*(byte *)(param_1 + 1) & 0x10) == 0) && (uVar16 < 10)) {
            uVar11 = uVar11 & 0xfffffffffffffff0;
            uVar16 = uVar16 + 1;
            if (*(int *)(uVar11 + 0x400) == 4) {
              if ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar4) {
                while ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar4) {
                  iVar14 = iVar14 + 1;
                  mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
                }
              }
              if ((param_1[3] & 0xfffffffffffffff0) == uVar11) {
                uVar15 = 0;
                do {
                  if ((*(int *)(uVar11 + 0x400) != 4) || (3999 < uVar15)) break;
                  FUN_ffffffff80c41730(&local_48);
                  uVar15 = uVar15 + 1;
                } while ((param_1[3] & 0xfffffffffffffff0) == uVar11);
              }
              goto LAB_ffffffff80e788c0;
            }
          }
          FUN_ffffffff80e46a70(param_1);
          uVar11 = param_1[3];
          if (((uVar11 & 1) == 0) &&
             ((((*(byte *)(param_1 + 1) & 0x10) != 0 || (9 < uVar16)) ||
              (*(int *)((uVar11 & 0xfffffffffffffff0) + 0x400) != 4)))) {
            if ((uVar11 & 2) == 0) {
              LOCK();
              bVar17 = uVar11 == param_1[3];
              if (bVar17) {
                param_1[3] = uVar11 | 2;
              }
              UNLOCK();
              if (!bVar17) goto LAB_ffffffff80e7893f;
            }
            lVar13 = FUN_ffffffff806e71b0(param_1);
            if ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar4) {
              while ((DAT_ffffffff83778910 & 0xfffffffffffffff8) == uVar4) {
                iVar14 = iVar14 + 1;
                mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
              }
            }
            FUN_ffffffff80e46b20(param_1,0,*param_1,param_2 * 4 + 3,1);
            if (param_2 == 0) {
              iVar9 = 0;
              FUN_ffffffff80e46f70(param_1);
            }
            else {
              iVar9 = FUN_ffffffff80e47100(param_1);
            }
            lVar12 = FUN_ffffffff806e71b0(param_1);
            local_58 = (local_58 - lVar13) + lVar12;
            uVar2 = uVar2 + 1;
            if (iVar9 != 0) goto LAB_ffffffff80e78acd;
          }
          else {
LAB_ffffffff80e7893f:
            FUN_ffffffff80e46af0(param_1);
          }
          goto LAB_ffffffff80e788c0;
        }
        LOCK();
        bVar17 = uVar11 == param_1[3];
        if (bVar17) {
          param_1[3] = uVar11 + 0x10;
        }
        UNLOCK();
      } while (!bVar17);
      iVar9 = 0;
LAB_ffffffff80e78acd:
      lVar13 = FUN_ffffffff806e71b0(param_1);
      puVar7 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
      uVar16 = (uint)uVar5;
      if (local_58 != 0 && DAT_ffffffff81d0b848 != 0) {
        if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                        -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
                -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
          FUN_ffffffff80658740
                    (&DAT_ffffffff82e40b20,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
        }
        (*(code *)puVar7)(DAT_ffffffff81d0b848,param_1,local_58,1,~uVar16 & 1,
                          uVar5 >> 4 & -(ulong)(uVar16 & 1));
      }
      puVar7 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
      if (uVar2 < local_40._4_4_ && DAT_ffffffff81d0b8a8 != 0) {
        if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                        -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
                -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
          FUN_ffffffff80658740
                    (&DAT_ffffffff82e40b40,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
        }
        (*(code *)puVar7)(DAT_ffffffff81d0b8a8,param_1,lVar13 - (local_58 + lVar10),1,~uVar16 & 1,
                          uVar5 >> 4 & -(ulong)(uVar16 & 1));
      }
      puVar7 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
      if (iVar9 == 0 && DAT_ffffffff81d0b788 != 0) {
        if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                        -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
                -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
          FUN_ffffffff80658740
                    (&DAT_ffffffff82e40b60,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
        }
        (*(code *)puVar7)(DAT_ffffffff81d0b788,param_1,1,0,0,0);
      }
      if (0 < iVar14) {
        do {
          mtx_lock_flags(&DAT_ffffffff83778910,0,0,0);
          iVar14 = iVar14 + -1;
        } while (iVar14 != 0);
      }
      if ((param_2 != 0) && (iVar8 != -1)) {
        FUN_ffffffff8076ada0();
      }
      if (iVar9 != 0) goto LAB_ffffffff80e78b8e;
    }
  }
  else {
    LOCK();
    bVar17 = uVar4 == param_1[3];
    if (bVar17) {
      param_1[3] = uVar4 + 0x10;
    }
    puVar7 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
    UNLOCK();
    if (!bVar17) goto LAB_ffffffff80e78833;
    if (DAT_ffffffff81d0b788 != 0) {
      if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                      -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
              -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff82e40b80,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
      }
      (*(code *)puVar7)(DAT_ffffffff81d0b788,param_1,1,0,0,0);
    }
  }
  psVar1 = (short *)(uVar3 + 0x112);
  *psVar1 = *psVar1 + 1;
  iVar9 = 0;
LAB_ffffffff80e78b8e:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return iVar9;
}

