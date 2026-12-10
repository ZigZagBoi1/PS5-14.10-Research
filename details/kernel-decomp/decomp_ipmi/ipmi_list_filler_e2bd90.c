// ipmi_list_filler_e2bd90 @ ffffffff80e2bd90  (PS5 kernel 14.22, Ghidra decompilation)


int ipmi_list_filler_e2bd90
              (int param_1,long param_2,uint param_3,int *param_4,long param_5,uint *param_6)

{
  byte *pbVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  code *pcVar4;
  ushort uVar5;
  short sVar6;
  int iVar7;
  uint uVar8;
  long lVar9;
  long lVar10;
  int iVar11;
  long lVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  long lVar16;
  uint uVar17;
  long *in_GS_OFFSET;
  long local_48;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  mtx_lock_flags(&DAT_ffffffff83fee0c8,0,0);
  if (DAT_ffffffff83fee110 == 1) {
    lVar9 = *in_GS_OFFSET;
    lVar16 = *(long *)(lVar9 + 8);
    uVar2 = *(undefined4 *)(lVar9 + 0x9c);
    uVar3 = *(undefined4 *)(lVar16 + 0xbc);
    FUN_ffffffff80cf7160(&local_48);
    lVar12 = (long)DAT_ffffffff84007120;
    (&DAT_ffffffff83fee120)[lVar12 * 0x40] = 0x702;
    (&DAT_ffffffff83fee128)[lVar12 * 0x20] = uVar2;
    (&DAT_ffffffff83fee12c)[lVar12 * 0x20] = uVar3;
    *(undefined4 *)(&DAT_ffffffff83fee122 + lVar12 * 0x40) = 0xffffffff;
    (&DAT_ffffffff83fee126)[lVar12 * 0x40] = 0xffff;
    (&DAT_ffffffff83fee130)[lVar12 * 0x10] = 1;
    (&DAT_ffffffff83fee138)[lVar12 * 0x10] = 0;
    (&DAT_ffffffff83fee140)[lVar12 * 0x10] = local_40 / 1000 + local_48 * 1000000;
    (&DAT_ffffffff83fee148)[lVar12 * 0x80] = 0;
    FUN_ffffffff80b67ac0(&DAT_ffffffff83fee160 + lVar12 * 0x80,lVar16 + 0x5e4,0x20);
    if (lVar9 + 0x294 == 0) {
      (&DAT_ffffffff83fee180)[(long)DAT_ffffffff84007120 * 0x80] = 0;
    }
    else {
      FUN_ffffffff80b67ac0
                (&DAT_ffffffff83fee180 + (long)DAT_ffffffff84007120 * 0x80,lVar9 + 0x294,0x20);
    }
    iVar15 = DAT_ffffffff84007120 + 1;
    DAT_ffffffff84007120 = 0;
    if (iVar15 < 800) {
      DAT_ffffffff84007120 = iVar15;
    }
  }
  else if (DAT_ffffffff83fee110 == 2) {
    mtx_unlock_flags(&DAT_ffffffff83fee0c8,0,0,0);
    iVar15 = -0x7ffdfff0;
    goto LAB_ffffffff80e2c47f;
  }
  DAT_ffffffff83fee110 = 2;
  mtx_unlock_flags(&DAT_ffffffff83fee0c8,0,0);
  if (param_1 == 0x7fffffff) {
    lVar9 = 0;
    do {
      if (*(ushort *)((long)&DAT_ffffffff83fee120 + lVar9) != 0xfff) {
        *(ushort *)((long)&DAT_ffffffff83fee120 + lVar9) =
             *(ushort *)((long)&DAT_ffffffff83fee120 + lVar9) | 0x8000;
      }
      lVar9 = lVar9 + 0x80;
    } while (lVar9 != 0x19000);
  }
  else {
    lVar9 = 0;
    do {
      pbVar1 = (byte *)((long)&DAT_ffffffff83fee120 + lVar9 + 1);
      *pbVar1 = *pbVar1 & 0x7f;
      lVar9 = lVar9 + 0x80;
    } while (lVar9 != 0x19000);
    lVar9 = 0;
    do {
      if ((*(ushort *)((long)&DAT_ffffffff83fee120 + lVar9) != 0xfff) &&
         (*(int *)((long)&DAT_ffffffff83fee12c + lVar9) == param_1)) {
        *(ushort *)((long)&DAT_ffffffff83fee120 + lVar9) =
             *(ushort *)((long)&DAT_ffffffff83fee120 + lVar9) | 0x8000;
      }
      lVar9 = lVar9 + 0x80;
    } while (lVar9 != 0x19000);
    id_dyn_user_e2c4b0(0x8001,param_1);
    id_dyn_user_e2c4b0(0x8004);
  }
  iVar15 = 0;
  iVar11 = 0;
  iVar14 = 0;
  uVar17 = 0;
  iVar13 = DAT_ffffffff84007120;
  do {
    iVar13 = iVar13 + -1;
    if (iVar13 < 0) {
      iVar13 = 799;
    }
    lVar9 = (long)iVar13;
    lVar16 = lVar9 * 0x80;
    if ((short)(&DAT_ffffffff83fee120)[lVar9 * 0x40] < 0) {
      iVar15 = iVar15 + 1;
      uVar5 = (&DAT_ffffffff83fee120)[lVar9 * 0x40] & 0x7fff;
      (&DAT_ffffffff83fee120)[lVar9 * 0x40] = uVar5;
      if ((ulong)((long)iVar15 * 0x30) <= (ulong)param_3) {
        lVar10 = (long)iVar11 * 0x30;
        *(ushort *)(param_2 + lVar10) = uVar5;
        lVar12 = param_2 + lVar10;
        *(undefined2 *)(param_2 + 2 + lVar10) = (&DAT_ffffffff83fee122)[lVar9 * 0x40];
        *(undefined2 *)(param_2 + 4 + lVar10) = *(undefined2 *)(&DAT_ffffffff83fee124 + lVar16);
        *(undefined2 *)(param_2 + 6 + lVar10) = (&DAT_ffffffff83fee126)[lVar9 * 0x40];
        *(undefined4 *)(param_2 + 8 + lVar10) = (&DAT_ffffffff83fee128)[lVar9 * 0x20];
        *(undefined4 *)(param_2 + 0xc + lVar10) = (&DAT_ffffffff83fee12c)[lVar9 * 0x20];
        *(undefined4 *)(param_2 + 0x10 + lVar10) =
             *(undefined4 *)(&DAT_ffffffff83fee130 + lVar9 * 0x10);
        *(undefined4 *)(param_2 + 0x14 + lVar10) =
             *(undefined4 *)((long)&DAT_ffffffff83fee130 + lVar16 + 4);
        *(undefined8 *)(param_2 + 0x18 + lVar10) = (&DAT_ffffffff83fee138)[lVar9 * 0x10];
        *(undefined8 *)(param_2 + 0x20 + lVar10) = (&DAT_ffffffff83fee140)[lVar9 * 0x10];
        *(undefined2 *)(param_2 + 0x2e + lVar10) = 0;
        if (uVar17 != 0) {
          uVar5 = 0;
          do {
            iVar7 = FUN_ffffffff80ae1a90((ulong)uVar5 + param_5,&DAT_ffffffff83fee148 + lVar16,0x18)
            ;
            if (iVar7 == 0) {
              *(ushort *)(lVar12 + 0x28) = uVar5;
              goto LAB_ffffffff80e2c1c5;
            }
            sVar6 = FUN_ffffffff8064dd10((ulong)uVar5 + param_5,0x20);
            uVar5 = uVar5 + 1 + sVar6;
          } while (uVar5 < uVar17);
        }
        FUN_ffffffff80b93f60((ulong)uVar17 + param_5,&DAT_ffffffff83fee148 + lVar16,0x18);
        sVar6 = FUN_ffffffff8064dd10(&DAT_ffffffff83fee148 + lVar16,0x18);
        if (sVar6 == 0x18) {
          *(undefined1 *)((ulong)uVar17 + param_5 + 0x18) = 0;
        }
        uVar8 = (ushort)(sVar6 + 1) + uVar17;
        *(short *)(lVar12 + 0x28) = (short)uVar17;
        if (uVar8 == 0) {
          uVar8 = 0;
        }
        else {
          uVar17 = uVar8;
LAB_ffffffff80e2c1c5:
          uVar5 = 0;
          do {
            iVar7 = FUN_ffffffff80ae1a90((ulong)uVar5 + param_5,&DAT_ffffffff83fee160 + lVar16,0x20)
            ;
            if (iVar7 == 0) {
              *(ushort *)(lVar12 + 0x2a) = uVar5;
              goto LAB_ffffffff80e2c26c;
            }
            sVar6 = FUN_ffffffff8064dd10((ulong)uVar5 + param_5,0x20);
            uVar5 = uVar5 + 1 + sVar6;
            uVar8 = uVar17;
          } while (uVar5 < uVar17);
        }
        FUN_ffffffff80b93f60((ulong)uVar8 + param_5,&DAT_ffffffff83fee160 + lVar16,0x20);
        sVar6 = FUN_ffffffff8064dd10(&DAT_ffffffff83fee160 + lVar16,0x20);
        if (sVar6 == 0x20) {
          *(undefined1 *)((ulong)uVar8 + param_5 + 0x20) = 0;
        }
        uVar17 = (ushort)(sVar6 + 1) + uVar8;
        *(short *)(lVar12 + 0x2a) = (short)uVar8;
        if (uVar17 == 0) {
          uVar17 = 0;
        }
        else {
LAB_ffffffff80e2c26c:
          uVar5 = 0;
          do {
            iVar7 = FUN_ffffffff80ae1a90((ulong)uVar5 + param_5,&DAT_ffffffff83fee180 + lVar16,0x20)
            ;
            if (iVar7 == 0) goto LAB_ffffffff80e2c01c;
            sVar6 = FUN_ffffffff8064dd10((ulong)uVar5 + param_5,0x20);
            uVar5 = uVar5 + 1 + sVar6;
          } while (uVar5 < uVar17);
        }
        uVar5 = (ushort)uVar17;
        FUN_ffffffff80b93f60((ulong)uVar17 + param_5,&DAT_ffffffff83fee180 + lVar16,0x20);
        sVar6 = FUN_ffffffff8064dd10(&DAT_ffffffff83fee180 + lVar16,0x20);
        if (sVar6 == 0x20) {
          *(undefined1 *)((ulong)uVar17 + param_5 + 0x20) = 0;
        }
        uVar17 = (ushort)(sVar6 + 1) + uVar17;
LAB_ffffffff80e2c01c:
        iVar11 = iVar11 + 1;
        *(ushort *)(lVar12 + 0x2c) = uVar5;
      }
    }
    iVar14 = iVar14 + 1;
  } while (iVar14 != 800);
  DAT_ffffffff84007120 = 0;
  bzero(&DAT_ffffffff83fee120,0x19000);
  lVar9 = 0xc;
  do {
    *(undefined8 *)(lVar9 + -0x7c011eec) = 0xffffffffffff0fff;
    *(undefined8 *)(lVar9 + -0x7c011ee4) = 0xffffffffffffffff;
    lVar9 = lVar9 + 0x80;
  } while (lVar9 != 0x1900c);
  mtx_lock_flags(&DAT_ffffffff83fee0c8,0,0,0);
  DAT_ffffffff83fee110 = 1;
  lVar9 = *in_GS_OFFSET;
  lVar16 = *(long *)(lVar9 + 8);
  uVar2 = *(undefined4 *)(lVar9 + 0x9c);
  uVar3 = *(undefined4 *)(lVar16 + 0xbc);
  FUN_ffffffff80cf7160(&local_48);
  lVar12 = (long)DAT_ffffffff84007120;
  (&DAT_ffffffff83fee120)[lVar12 * 0x40] = 0x701;
  (&DAT_ffffffff83fee128)[lVar12 * 0x20] = uVar2;
  (&DAT_ffffffff83fee12c)[lVar12 * 0x20] = uVar3;
  *(undefined4 *)(&DAT_ffffffff83fee122 + lVar12 * 0x40) = 0xffffffff;
  (&DAT_ffffffff83fee126)[lVar12 * 0x40] = 0xffff;
  (&DAT_ffffffff83fee130)[lVar12 * 0x10] = 1;
  (&DAT_ffffffff83fee138)[lVar12 * 0x10] = 0;
  (&DAT_ffffffff83fee140)[lVar12 * 0x10] = local_40 / 1000 + local_48 * 1000000;
  (&DAT_ffffffff83fee148)[lVar12 * 0x80] = 0;
  FUN_ffffffff80b67ac0(&DAT_ffffffff83fee160 + lVar12 * 0x80,lVar16 + 0x5e4,0x20);
  if (lVar9 + 0x294 == 0) {
    (&DAT_ffffffff83fee180)[(long)DAT_ffffffff84007120 * 0x80] = 0;
  }
  else {
    FUN_ffffffff80b67ac0
              (&DAT_ffffffff83fee180 + (long)DAT_ffffffff84007120 * 0x80,lVar9 + 0x294,0x20);
  }
  DAT_ffffffff84007120 = DAT_ffffffff84007120 + 1;
  if (799 < DAT_ffffffff84007120) {
    DAT_ffffffff84007120 = 0;
  }
  mtx_unlock_flags(&DAT_ffffffff83fee0c8,0,0,0);
  *param_4 = iVar11;
  *param_6 = uVar17;
LAB_ffffffff80e2c47f:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar15;
}

