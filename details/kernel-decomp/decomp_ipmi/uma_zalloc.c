// uma_zalloc @ ffffffff806446e0  (PS5 kernel 14.22, Ghidra decompilation)


void * uma_zalloc(long param_1,ulong param_2,uint param_3)

{
  code *pcVar1;
  byte bVar2;
  short sVar3;
  int iVar4;
  int iVar5;
  long *plVar6;
  long lVar7;
  undefined8 *puVar8;
  long lVar9;
  long *plVar10;
  void *pvVar11;
  ushort uVar12;
  uint uVar13;
  uint uVar14;
  long *plVar15;
  ulong uVar16;
  ulong uVar17;
  long in_GS_OFFSET;
  void *local_40;
  long local_38;
  
  uVar13 = param_3 & 0xffff7fff;
  local_38 = __stack_chk_guard;
  FUN_ffffffff808aeab0();
  plVar15 = (long *)(param_1 + 0x180 + (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40);
  while( true ) {
    lVar9 = *plVar15;
    lVar7 = plVar15[1];
    if ((lVar7 != 0) && (0 < *(short *)(lVar7 + 0x10))) break;
LAB_ffffffff806447a7:
    if (((lVar9 != 0) && (*(ushort *)(lVar9 + 2) != 0)) &&
       (*(ushort *)(lVar9 + 4) <= *(ushort *)(lVar9 + 2))) {
      lVar7 = (ulong)*(uint *)(in_GS_OFFSET + 0x34) * 0x3d;
      bVar2 = (&DAT_ffffffff8373a950)[lVar7];
      if (bVar2 == 0) {
        FUN_ffffffff80e0fc00
                  (lVar7 + -0x7c8c5687,(long)&DAT_ffffffff8373a951 + lVar7,
                   &DAT_ffffffff8373a965 + lVar7);
        bVar2 = (&DAT_ffffffff8373a950)[lVar7];
      }
      (&DAT_ffffffff8373a950)[lVar7] = (char)(bVar2 + 1) + (char)((bVar2 + 1) / 0x14) * -0x14;
      uVar12 = *(ushort *)(lVar9 + 2);
      uVar17 = (ulong)(ushort)((ushort)*(byte *)(lVar7 + -0x7c8c5687 + (ulong)bVar2) % uVar12);
      lVar7 = *(long *)(lVar9 + 8);
      pvVar11 = *(void **)(lVar9 + 0x10 + uVar17 * 8);
      if (lVar7 != 0) {
        *(undefined8 *)(lVar7 + 8 + uVar17 * 8) = *(undefined8 *)(lVar7 + (ulong)uVar12 * 8);
        uVar12 = *(ushort *)(lVar9 + 2);
      }
      *(undefined8 *)(lVar9 + 0x10 + uVar17 * 8) = *(undefined8 *)(lVar9 + 8 + (ulong)uVar12 * 8);
      *(ushort *)(lVar9 + 2) = uVar12 - 1;
      if (pvVar11 != (void *)0x0) goto LAB_ffffffff80644c74;
    }
    lVar9 = plVar15[1];
    plVar15[1] = 0;
    FUN_ffffffff808aead0();
    if (lVar9 != 0) {
      puVar8 = &DAT_ffffffff81d01bb0;
      uVar17 = (ulong)*(uint *)(param_1 + 200);
      if ((*(uint *)(param_1 + 200) & 0x10000000) != 0) {
        uVar17 = param_2;
      }
      if (DAT_ffffffff81d01bc0 != 0) {
        puVar8 = &DAT_ffffffff81d01bb0;
        iVar4 = DAT_ffffffff81d01bc0;
        do {
          if (*(short *)(lVar9 + 0x12) <= iVar4) goto LAB_ffffffff806448e3;
          iVar4 = *(int *)(puVar8 + 5);
          puVar8 = puVar8 + 3;
        } while (iVar4 != 0);
      }
      puVar8 = puVar8 + -3;
LAB_ffffffff806448e3:
      uma_zfree(*puVar8,lVar9,uVar17);
    }
    if ((((*(byte *)(param_1 + 0xca) & 1) != 0) || (*(short *)(param_1 + 0x120) == 0)) ||
       (DAT_ffffffff81d01e10 != 0)) goto LAB_ffffffff80644e26;
    iVar4 = FUN_ffffffff806d0570(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
    if (iVar4 == 0) {
      mtx_lock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
    }
    FUN_ffffffff808aeab0();
    lVar9 = (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40;
    LOCK();
    *(long *)(param_1 + 0x100) = *(long *)(param_1 + 0x100) + *(long *)(param_1 + 400 + lVar9);
    UNLOCK();
    plVar15 = (long *)(param_1 + 0x180 + lVar9);
    LOCK();
    *(long *)(param_1 + 0x110) = *(long *)(param_1 + 0x110) + *(long *)(param_1 + 0x198 + lVar9);
    UNLOCK();
    *(undefined8 *)(param_1 + 400 + lVar9) = 0;
    *(undefined8 *)(param_1 + 0x198 + lVar9) = 0;
    if (*(long *)(param_1 + 0x188 + lVar9) == 0) {
      plVar10 = *(long **)(param_1 + 0x60);
      if (plVar10 == (long *)0x0) {
        FUN_ffffffff808aead0();
        if ((iVar4 == 0) && (*(ushort *)(param_1 + 0x120) < 0xfd)) {
          *(ushort *)(param_1 + 0x120) = *(ushort *)(param_1 + 0x120) + 1;
        }
        mtx_unlock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
        uVar14 = *(uint *)(param_1 + 200);
        if (((uVar14 & 0x10000) != 0 || DAT_ffffffff81d01e10 != 0) ||
           ((uVar17 = (ulong)uVar14, (uVar14 & 0x10000000) != 0 &&
            (uVar17 = param_2 | 0x10000000, (param_2 & 0x10000000) != 0))))
        goto LAB_ffffffff80644e26;
        plVar15 = &DAT_ffffffff81d01bb0;
        iVar4 = 0x201;
        if (-1 < (int)uVar17) {
          iVar4 = (param_3 & 0x200) + 1;
        }
        if (DAT_ffffffff81d01bc0 != 0) {
          plVar15 = &DAT_ffffffff81d01bb0;
          iVar5 = DAT_ffffffff81d01bc0;
          do {
            if ((int)(uint)*(ushort *)(param_1 + 0x120) <= iVar5) goto LAB_ffffffff80644a74;
            iVar5 = (int)plVar15[5];
            plVar15 = plVar15 + 3;
          } while (iVar5 != 0);
        }
        plVar15 = plVar15 + -3;
LAB_ffffffff80644a74:
        lVar9 = *plVar15;
        if (lVar9 == param_1) {
          if ((int)plVar15[5] != 0) {
            plVar15 = plVar15 + 3;
          }
          lVar9 = *plVar15;
        }
        plVar10 = (long *)uma_zalloc(lVar9,uVar17,iVar4);
        if (plVar10 == (long *)0x0) goto LAB_ffffffff80644e26;
        *(undefined2 *)(plVar10 + 2) = 0;
        sVar3 = (short)plVar15[2];
        *(short *)((long)plVar10 + 0x12) = sVar3;
        pcVar1 = *(code **)(param_1 + 0xb0);
        uVar14 = (uint)*(ushort *)(param_1 + 0x120);
        if ((int)sVar3 < (int)(uint)*(ushort *)(param_1 + 0x120)) {
          uVar14 = (int)sVar3;
        }
        if (3 < ((ulong)((long)&LAB_ffffffff80474a48 + -(long)pcVar1) >> 3 | -(long)pcVar1 << 0x3d))
        {
          FUN_ffffffff80658740(&DAT_ffffffff81d01fd0,pcVar1);
        }
        sVar3 = (*pcVar1)(*(undefined8 *)(param_1 + 0xc0),plVar10 + 3,uVar14,uVar13);
        *(short *)(plVar10 + 2) = sVar3;
        if ((sVar3 != 0) && (*(long *)(param_1 + 0xa0) != 0)) {
          uVar17 = 0;
          if (0 < sVar3) {
            do {
              pcVar1 = *(code **)(param_1 + 0xa0);
              if (0x26 < ((ulong)((long)&LAB_ffffffff80470220 + -(long)pcVar1) >> 3 |
                         -(long)pcVar1 << 0x3d)) {
                FUN_ffffffff80658740(&DAT_ffffffff81d01ff0,pcVar1);
              }
              iVar4 = (*pcVar1)(plVar10[uVar17 + 3],*(undefined4 *)(param_1 + 0xcc),uVar13);
              sVar3 = (short)plVar10[2];
            } while ((iVar4 == 0) && (uVar17 = uVar17 + 1, (long)uVar17 < (long)sVar3));
          }
          iVar4 = (int)sVar3;
          if ((int)uVar17 != iVar4) {
            pcVar1 = *(code **)(param_1 + 0xb8);
            if (0x13 < ((ulong)((long)&LAB_ffffffff80470328 + -(long)pcVar1) >> 3 |
                       -(long)pcVar1 << 0x3d)) {
              FUN_ffffffff80658740(&DAT_ffffffff81d02010,pcVar1);
              iVar4 = (int)(short)plVar10[2];
            }
            (*pcVar1)(*(undefined8 *)(param_1 + 0xc0),plVar10 + 3 + (uVar17 & 0xffffffff),
                      iVar4 - (int)uVar17);
            sVar3 = (short)uVar17;
            *(short *)(plVar10 + 2) = sVar3;
          }
        }
        if (sVar3 == 0) {
          uVar17 = (ulong)*(uint *)(param_1 + 200);
          if ((*(uint *)(param_1 + 200) & 0x10000000) != 0) {
            uVar17 = param_2;
          }
          if (DAT_ffffffff81d01bc0 == 0) {
            puVar8 = &DAT_ffffffff81d01bb0;
            goto LAB_ffffffff80644e0e;
          }
          puVar8 = &DAT_ffffffff81d01bb0;
          iVar4 = DAT_ffffffff81d01bc0;
          goto LAB_ffffffff80644db0;
        }
        mtx_lock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
        FUN_ffffffff808aeab0();
        lVar9 = (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40;
        plVar15 = (long *)(param_1 + 0x180 + lVar9);
        if (*(long *)(param_1 + 0x188 + lVar9) == 0) {
          plVar15[1] = (long)plVar10;
        }
        else {
          lVar9 = *(long *)(param_1 + 0x60);
          *plVar10 = lVar9;
          if (lVar9 != 0) {
            *(long **)(lVar9 + 8) = plVar10;
          }
          *(undefined8 *)(param_1 + 0x60) = plVar10;
          plVar10[1] = param_1 + 0x60;
        }
      }
      else {
        lVar9 = *plVar10;
        if (lVar9 == 0) {
          plVar6 = (long *)plVar10[1];
          if ((long *)*plVar6 != plVar10) goto LAB_ffffffff80644e56;
          lVar9 = 0;
        }
        else {
          if (*(long **)(lVar9 + 8) != plVar10) {
            FUN_ffffffff80a01050();
            FUN_ffffffff80a01880
                      (0xffffffff80644e92,plVar10,*plVar10,*(undefined8 *)(*plVar10 + 8),plVar10);
            FUN_ffffffff80ec8050
                      (0x48,
                       "Bad link in \"ub_link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                       ,plVar10,*plVar10,*(undefined8 *)(*plVar10 + 8),plVar10);
                    /* WARNING: Does not return */
            pcVar1 = (code *)invalidInstructionException();
            (*pcVar1)();
          }
          if (*(long **)plVar10[1] != plVar10) {
LAB_ffffffff80644e56:
            FUN_ffffffff80a01050();
            FUN_ffffffff80a017c0
                      (0xffffffff80644e56,plVar10,(undefined8 *)plVar10[1],*(undefined8 *)plVar10[1]
                      );
            FUN_ffffffff80ec8050
                      (0x4c,
                       "Bad link in \"ub_link\", elm != prev->next, elm=%p elm->prev=%p *elm->prev=%p"
                       ,plVar10,(undefined8 *)plVar10[1],*(undefined8 *)plVar10[1]);
                    /* WARNING: Does not return */
            pcVar1 = (code *)invalidInstructionException();
            (*pcVar1)();
          }
          *(undefined8 **)(lVar9 + 8) = (undefined8 *)plVar10[1];
          lVar9 = *plVar10;
          plVar6 = (long *)plVar10[1];
        }
        *plVar6 = lVar9;
        plVar15[1] = (long)plVar10;
      }
    }
    mtx_unlock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0);
  }
  uVar12 = *(short *)(lVar7 + 0x10) - 1;
  *(ushort *)(lVar7 + 0x10) = uVar12;
  pvVar11 = *(void **)(lVar7 + 0x18 + (ulong)uVar12 * 8);
  if (pvVar11 == (void *)0x0) goto LAB_ffffffff806447a7;
LAB_ffffffff80644c74:
  plVar15[2] = plVar15[2] + 1;
  FUN_ffffffff808aead0();
  pcVar1 = *(code **)(param_1 + 0x90);
  if (pcVar1 != (code *)0x0) {
    if (0xb < ((ulong)((long)&LAB_ffffffff80470e78 + -(long)pcVar1) >> 3 | -(long)pcVar1 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81d01df0,pcVar1);
    }
    iVar4 = (*pcVar1)(pvVar11,*(undefined4 *)(param_1 + 0xcc),param_2,uVar13);
    if (iVar4 != 0) {
      LOCK();
      *(long *)(param_1 + 0x108) = *(long *)(param_1 + 0x108) + 1;
      UNLOCK();
      pcVar1 = *(code **)(param_1 + 0xa8);
      local_40 = pvVar11;
      if (pcVar1 != (code *)0x0) {
        if (0x10b < ((ulong)((long)&LAB_ffffffff804747b8 + -(long)pcVar1) >> 3 |
                    -(long)pcVar1 << 0x3d)) {
          FUN_ffffffff80658740(&DAT_ffffffff81d020f0,pcVar1);
        }
        (*pcVar1)(pvVar11,*(undefined4 *)(param_1 + 0xcc));
      }
      LOCK();
      *(long *)(param_1 + 0x110) = *(long *)(param_1 + 0x110) + 1;
      UNLOCK();
      pcVar1 = *(code **)(param_1 + 0xb8);
      if (0x13 < ((ulong)((long)&LAB_ffffffff80470328 + -(long)pcVar1) >> 3 | -(long)pcVar1 << 0x3d)
         ) {
        FUN_ffffffff80658740(&DAT_ffffffff81d02110,pcVar1);
      }
      (*pcVar1)(*(undefined8 *)(param_1 + 0xc0),&local_40,1);
      pvVar11 = (void *)0x0;
LAB_ffffffff80644d5a:
      if (__stack_chk_guard == local_38) {
        return pvVar11;
      }
      goto LAB_ffffffff80644ed4;
    }
  }
  if ((param_3 & 0x100) != 0) {
    if ((*(byte *)(param_1 + 0xc9) & 0x80) == 0) {
      bzero(pvVar11,(ulong)*(uint *)(param_1 + 0xcc));
    }
    else {
      uVar16 = 0;
      uVar17 = DAT_ffffffff83f4ed48;
      do {
        if ((uVar17 >> (uVar16 & 0x3f) & 1) != 0) {
          bzero((void *)((long)(int)uVar16 * 0x980 + (long)pvVar11),(ulong)*(uint *)(param_1 + 0xcc)
               );
          uVar17 = DAT_ffffffff83f4ed48;
        }
        uVar13 = (int)uVar16 + 1;
        uVar16 = (ulong)uVar13;
      } while (uVar13 <= DAT_ffffffff83f4ed18);
    }
  }
  goto LAB_ffffffff80644d5a;
  while( true ) {
    iVar4 = *(int *)(puVar8 + 5);
    puVar8 = puVar8 + 3;
    if (iVar4 == 0) break;
LAB_ffffffff80644db0:
    if (*(short *)((long)plVar10 + 0x12) <= iVar4) goto LAB_ffffffff80644e12;
  }
LAB_ffffffff80644e0e:
  puVar8 = puVar8 + -3;
LAB_ffffffff80644e12:
  uma_zfree(*puVar8,plVar10,uVar17);
  LOCK();
  *(long *)(param_1 + 0x108) = *(long *)(param_1 + 0x108) + 1;
  UNLOCK();
LAB_ffffffff80644e26:
  if (__stack_chk_guard == local_38) {
    pvVar11 = (void *)FUN_ffffffff806440c0(param_1,param_2,uVar13);
    return pvVar11;
  }
LAB_ffffffff80644ed4:
  FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

