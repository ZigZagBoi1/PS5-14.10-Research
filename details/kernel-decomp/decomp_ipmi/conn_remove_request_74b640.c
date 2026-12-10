// conn_remove_request_74b640 @ ffffffff8074b640  (PS5 kernel 14.22, Ghidra decompilation)


void conn_remove_request_74b640(long param_1,undefined8 param_2)

{
  uint *puVar1;
  int *piVar2;
  int iVar3;
  code *pcVar4;
  bool bVar5;
  bool bVar6;
  bool bVar7;
  int iVar8;
  uint uVar9;
  long lVar10;
  undefined8 uVar11;
  long lVar12;
  undefined8 *puVar13;
  undefined4 uVar14;
  int iVar15;
  long *plVar16;
  long *in_GS_OFFSET;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_40 = 0;
  lVar10 = ipmi_event_alloc();
  uVar14 = *(undefined4 *)(*(long *)(param_1 + 0x28) + 0x3c);
  iVar15 = *(int *)(*(long *)(param_1 + 0x28) + 0x38);
  while( true ) {
    while( true ) {
      iVar8 = ipmi_acquire_kid(iVar15,0x8001,&local_40,uVar14);
      LOCK();
      *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
      UNLOCK();
      sx_xlock(DAT_ffffffff8277e218,0,0,0);
      if (iVar8 != 0) break;
      sx_xlock(local_40 + 0x28,0,0,0);
      sx_xlock(*(undefined8 *)(param_1 + 0x28),0,0,0);
      lVar12 = *(long *)(param_1 + 0x28);
      iVar8 = *(int *)(lVar12 + 0x38);
      if (iVar8 == iVar15) {
        uVar9 = *(uint *)(lVar12 + 0x20);
        if ((uVar9 & 0x2000000) != 0) {
          bVar5 = true;
          plVar16 = *(long **)(DAT_ffffffff8277e218 + 0x38);
          if (plVar16 == (long *)0x0) goto LAB_ffffffff8074baa0;
          goto LAB_ffffffff8074ba48;
        }
        if ((uVar9 & 0xfdff0004) == 0x8020004) {
          FUN_ffffffff8074b520(local_40);
          *(int *)(local_40 + 0x70) = *(int *)(local_40 + 0x70) + -1;
          *(int *)(local_40 + 0x74) = *(int *)(local_40 + 0x74) + -1;
          FUN_ffffffff8074bda0(*(undefined8 *)(param_1 + 0x28));
          *(undefined1 *)(*(long *)(param_1 + 0x28) + 0x23) = 0x10;
        }
        else if ((uVar9 & 0xfdff0004) == 0x8010004) {
          FUN_ffffffff8074b520(local_40);
          *(int *)(local_40 + 0x70) = *(int *)(local_40 + 0x70) + -1;
          FUN_ffffffff8074bda0(*(undefined8 *)(param_1 + 0x28));
          *(undefined1 *)(*(long *)(param_1 + 0x28) + 0x23) = 1;
        }
        goto LAB_ffffffff8074bafe;
      }
      uVar14 = *(undefined4 *)(lVar12 + 0x3c);
      sx_xunlock(lVar12,0,0);
      sx_xunlock(local_40 + 0x28,0,0);
      sx_xunlock(DAT_ffffffff8277e218,0,0);
      LOCK();
      piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar15 = *piVar2;
      *piVar2 = *piVar2 + -1;
      UNLOCK();
      if (iVar15 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
      }
      local_40 = 0;
      iVar15 = iVar8;
    }
    sx_xlock(*(undefined8 *)(param_1 + 0x28),0,0,0);
    lVar12 = *(long *)(param_1 + 0x28);
    iVar8 = *(int *)(lVar12 + 0x38);
    if (iVar8 == iVar15) break;
    uVar14 = *(undefined4 *)(lVar12 + 0x3c);
    sx_xunlock(lVar12,0,0);
    sx_xunlock(DAT_ffffffff8277e218,0,0);
    LOCK();
    piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar3 = *piVar2;
    *piVar2 = *piVar2 + -1;
    UNLOCK();
    iVar15 = iVar8;
    if (iVar3 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
  }
  uVar9 = *(uint *)(lVar12 + 0x20);
  if ((uVar9 & 4) != 0) {
    do {
      *(uint *)(lVar12 + 0x20) = uVar9 | 8;
      sx_xunlock(DAT_ffffffff8277e218,0,0);
      FUN_ffffffff80e322f0
                (*(undefined8 *)(param_1 + 0x28),*(undefined8 *)(param_1 + 0x28),0x2000,param_2,
                 DAT_ffffffff83b603d0,0,0x100);
      sx_xlock(DAT_ffffffff8277e218,0,0,0);
      sx_xlock(*(undefined8 *)(param_1 + 0x28),0,0,0);
      puVar1 = (uint *)(*(long *)(param_1 + 0x28) + 0x20);
      *puVar1 = *puVar1 & 0xfffffff7;
      lVar12 = *(long *)(param_1 + 0x28);
      uVar9 = *(uint *)(lVar12 + 0x20);
    } while ((uVar9 & 4) != 0);
  }
  if ((uVar9 & 0x2000000) == 0) {
    bVar6 = false;
    plVar16 = (long *)0x0;
  }
  else {
    plVar16 = *(long **)(DAT_ffffffff8277e218 + 0x38);
    if (plVar16 != (long *)0x0) {
      do {
        if ((((int)plVar16[3] == *(int *)(param_1 + 8)) &&
            (*(int *)((long)plVar16 + 0x1c) == *(int *)(param_1 + 0x20))) &&
           ((*(int *)((long)plVar16 + 0x4c) == -1 ||
            ((*(uint *)((long)plVar16 + 0x14) & 0x500) != 0)))) {
          *(uint *)((long)plVar16 + 0x14) = *(uint *)((long)plVar16 + 0x14) & 0xfffffffe;
          lVar12 = *plVar16;
          if (lVar12 == 0) {
            if (*(long **)plVar16[1] != plVar16) {
LAB_ffffffff8074bcc6:
              FUN_ffffffff80a01050();
              FUN_ffffffff80a017c0
                        (0xffffffff8074bcc6,plVar16,(undefined8 *)plVar16[1],
                         *(undefined8 *)plVar16[1]);
              puVar13 = (undefined8 *)plVar16[1];
              uVar11 = 0x28;
              goto LAB_ffffffff8074bd4d;
            }
            *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)plVar16[1];
          }
          else {
            if (*(long **)(lVar12 + 8) != plVar16) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a01880
                        (0xffffffff8074bcf3,plVar16,*plVar16,*(undefined8 *)(*plVar16 + 8),plVar16);
              lVar10 = *plVar16;
              uVar11 = 0x24;
              goto LAB_ffffffff8074bd89;
            }
            if (*(long **)plVar16[1] != plVar16) goto LAB_ffffffff8074bcc6;
            *(undefined8 **)(lVar12 + 8) = (undefined8 *)plVar16[1];
          }
          bVar6 = true;
          *(long *)plVar16[1] = *plVar16;
          *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
          lVar12 = *(long *)(param_1 + 0x28);
          goto LAB_ffffffff8074b955;
        }
        plVar16 = (long *)*plVar16;
      } while (plVar16 != (long *)0x0);
    }
    plVar16 = (long *)0x0;
    bVar6 = false;
LAB_ffffffff8074b955:
    if ((*(uint *)(lVar12 + 0x20) & 0xffff0004) == 0x2010000) {
      FUN_ffffffff8074bda0();
      *(undefined1 *)(*(long *)(param_1 + 0x28) + 0x23) = 1;
      lVar12 = *(long *)(param_1 + 0x28);
    }
  }
  sx_xunlock(lVar12,0,0);
  sx_xunlock(DAT_ffffffff8277e218,0,0);
  LOCK();
  piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
  iVar15 = *piVar2;
  *piVar2 = *piVar2 + -1;
  UNLOCK();
  if (iVar15 == -0x7fffffff) {
    FUN_ffffffff808c3e40();
  }
  goto joined_r0xffffffff8074b9ba;
  while (plVar16 = (long *)*plVar16, plVar16 != (long *)0x0) {
LAB_ffffffff8074ba48:
    if ((((int)plVar16[3] == *(int *)(param_1 + 8)) &&
        (*(int *)((long)plVar16 + 0x1c) == *(int *)(param_1 + 0x20))) &&
       ((*(int *)((long)plVar16 + 0x4c) == -1 || ((*(uint *)((long)plVar16 + 0x14) & 0x500) != 0))))
    {
      *(uint *)((long)plVar16 + 0x14) = *(uint *)((long)plVar16 + 0x14) & 0xfffffffe;
      lVar12 = *plVar16;
      if (lVar12 == 0) {
        if (*(long **)plVar16[1] != plVar16) goto LAB_ffffffff8074bd22;
        *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)plVar16[1];
      }
      else {
        if (*(long **)(lVar12 + 8) != plVar16) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a01880
                    (0xffffffff8074bd5c,plVar16,*plVar16,*(undefined8 *)(*plVar16 + 8),plVar16);
          lVar10 = *plVar16;
          uVar11 = 0x1c;
LAB_ffffffff8074bd89:
          FUN_ffffffff80ec8050
                    (uVar11,
                     "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                     ,plVar16,lVar10,*(undefined8 *)(lVar10 + 8),plVar16);
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        if (*(long **)plVar16[1] != plVar16) {
LAB_ffffffff8074bd22:
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0
                    (0xffffffff8074bd22,plVar16,(undefined8 *)plVar16[1],*(undefined8 *)plVar16[1]);
          puVar13 = (undefined8 *)plVar16[1];
          uVar11 = 0x20;
LAB_ffffffff8074bd4d:
          FUN_ffffffff80ec8050
                    (uVar11,"Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                     plVar16,puVar13,*puVar13);
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        *(undefined8 **)(lVar12 + 8) = (undefined8 *)plVar16[1];
      }
      bVar6 = true;
      *(long *)plVar16[1] = *plVar16;
      bVar7 = false;
      *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
      lVar12 = *(long *)(param_1 + 0x28);
      uVar9 = *(uint *)(lVar12 + 0x20);
      goto LAB_ffffffff8074baa7;
    }
  }
LAB_ffffffff8074baa0:
  plVar16 = (long *)0x0;
  bVar7 = true;
  bVar6 = false;
LAB_ffffffff8074baa7:
  if ((uVar9 & 0xffff0004) == 0x2020004) {
    FUN_ffffffff8074b520(local_40);
    bVar5 = false;
    *(undefined1 *)(*(long *)(param_1 + 0x28) + 0x23) = 0x10;
    *(undefined4 *)(lVar10 + 0x10) = 0x30;
    *(undefined4 *)(lVar10 + 0x18) =
         *(undefined4 *)(*(long *)(*(long *)(param_1 + 0x28) + 0x460) + 8);
  }
  else if ((uVar9 & 0xffff0004) == 0x2010004) {
    if (bVar7) {
      *(uint *)(lVar12 + 0x20) = uVar9 & 0x1ffff | 0x10000000;
LAB_ffffffff8074bafe:
      bVar5 = true;
      bVar6 = false;
      plVar16 = (long *)0x0;
    }
    else {
      FUN_ffffffff8074b520(local_40);
      *(int *)(local_40 + 0x70) = *(int *)(local_40 + 0x70) + -1;
      FUN_ffffffff8074bda0(*(undefined8 *)(param_1 + 0x28));
      bVar6 = true;
      *(undefined1 *)(*(long *)(param_1 + 0x28) + 0x23) = 1;
    }
  }
  sx_xunlock(*(undefined8 *)(param_1 + 0x28),0,0);
  sx_xunlock(local_40 + 0x28,0,0);
  if (!bVar5) {
    ipmi_d923c0(local_40,lVar10);
    lVar10 = 0;
  }
  sx_xunlock(DAT_ffffffff8277e218,0,0);
  LOCK();
  piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
  iVar8 = *piVar2;
  *piVar2 = *piVar2 + -1;
  UNLOCK();
  if (iVar8 == -0x7fffffff) {
    FUN_ffffffff808c3e40();
  }
  if ((((bVar6) && ((int)plVar16[9] != -1)) && ((*(byte *)((long)plVar16 + 0x15) & 4) == 0)) &&
     ((*(int *)((long)plVar16 + 0x4c) == -1 &&
      (lVar12 = FUN_ffffffff80d92440(local_40,(int)plVar16[2]), lVar12 != 0)))) {
    FUN_ffffffff80d917a0(lVar12);
  }
  ipmi_release_kid(iVar15,0x8001,0);
joined_r0xffffffff8074b9ba:
  if (bVar6) {
    lVar12 = plVar16[0xe];
    if (lVar12 != 0) {
      uVar11 = chanbuf_7cc0(lVar12);
      chanbuf_free_7b90(lVar12,uVar11);
      FUN_ffffffff805a7920(plVar16[0xe]);
      uma_zfree(DAT_ffffffff8277e230,plVar16[0xe],0);
      plVar16[0xe] = 0;
    }
    uma_zfree(DAT_ffffffff8277e228,plVar16,0);
  }
  if (lVar10 != 0) {
    FUN_ffffffff80d917a0(lVar10);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return;
}

