// ipmi_c7eae0 @ ffffffff80c7eae0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmi_c7eae0(ulong param_1,long param_2,int param_3)

{
  uint *puVar1;
  int *piVar2;
  long lVar3;
  code *pcVar4;
  bool bVar5;
  bool bVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  long lVar10;
  undefined8 uVar11;
  undefined8 *puVar12;
  uint uVar13;
  int iVar14;
  ulong uVar15;
  ulong uVar16;
  undefined4 uVar17;
  int iVar18;
  long *unaff_R15;
  long *in_GS_OFFSET;
  long local_90;
  undefined8 local_70;
  long local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  uVar15 = param_1 & 0xffffffff;
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_68 = 0;
  local_58 = 0;
  iVar7 = ipmi_acquire_kid(param_1,0x8004,&local_60,*(undefined4 *)(param_2 + 0xbc));
  local_90 = 0x30000;
  iVar14 = (int)param_1;
  if (iVar7 != 0) {
    iVar18 = -1;
    uVar17 = 0;
    uVar16 = 0xffffffff;
    local_70 = 0xa0020320;
    iVar9 = iVar7;
    goto joined_r0xffffffff80c7f7a8;
  }
  FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
  if (param_3 == 0) {
LAB_ffffffff80c7edda:
    iVar9 = ipmi_destroy_kid(uVar15,0x8004,param_2,param_3);
    if (iVar9 == 0) {
      uVar17 = *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x3c);
      uVar16 = (ulong)*(uint *)(*(long *)(local_60 + 0x28) + 0x38);
      while( true ) {
        while( true ) {
          iVar9 = ipmi_acquire_kid(uVar16,0x8001,&local_68,uVar17);
          LOCK();
          *(int *)(*in_GS_OFFSET + 0x5a8) = *(int *)(*in_GS_OFFSET + 0x5a8) + 1;
          UNLOCK();
          sx_xlock(DAT_ffffffff8277e218,0,0,0);
          if (iVar9 != 0) break;
          sx_xlock(local_68 + 0x28,0,0,0);
          sx_xlock(*(undefined8 *)(local_60 + 0x28),0,0,0);
          lVar10 = *(long *)(local_60 + 0x28);
          uVar13 = *(uint *)(lVar10 + 0x38);
          if (uVar13 == (uint)uVar16) {
            if (*(long *)(lVar10 + 0x460) == 0) {
              iVar18 = -1;
            }
            else {
              iVar18 = *(int *)(*(long *)(lVar10 + 0x460) + 8);
            }
            iVar9 = *(int *)(lVar10 + 0x1a8);
            bVar5 = true;
            if ((*(byte *)(lVar10 + 0x23) & 0x12) == 0) {
              bVar6 = false;
              goto LAB_ffffffff80c7f48a;
            }
            unaff_R15 = *(long **)(DAT_ffffffff8277e218 + 0x38);
            if (unaff_R15 == (long *)0x0) goto LAB_ffffffff80c7f47f;
            goto LAB_ffffffff80c7f428;
          }
          uVar17 = *(undefined4 *)(lVar10 + 0x3c);
          sx_xunlock(lVar10,0,0);
          sx_xunlock(local_68 + 0x28,0,0);
          sx_xunlock(DAT_ffffffff8277e218,0,0);
          LOCK();
          piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
          iVar9 = *piVar2;
          *piVar2 = *piVar2 + -1;
          UNLOCK();
          if (iVar9 == -0x7fffffff) {
            FUN_ffffffff808c3e40();
          }
          local_68 = 0;
          uVar16 = (ulong)uVar13;
        }
        sx_xlock(*(undefined8 *)(local_60 + 0x28),0,0,0);
        lVar10 = *(long *)(local_60 + 0x28);
        uVar13 = *(uint *)(lVar10 + 0x38);
        if (uVar13 == (uint)uVar16) break;
        uVar17 = *(undefined4 *)(lVar10 + 0x3c);
        sx_xunlock(lVar10,0,0);
        sx_xunlock(DAT_ffffffff8277e218,0,0);
        LOCK();
        piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
        iVar9 = *piVar2;
        *piVar2 = *piVar2 + -1;
        UNLOCK();
        uVar16 = (ulong)uVar13;
        if (iVar9 == -0x7fffffff) {
          FUN_ffffffff808c3e40();
          uVar16 = (ulong)uVar13;
        }
      }
      if (*(long *)(lVar10 + 0x460) == 0) {
        iVar18 = -1;
      }
      else {
        iVar18 = *(int *)(*(long *)(lVar10 + 0x460) + 8);
      }
      iVar9 = *(int *)(lVar10 + 0x1a8);
      uVar13 = *(uint *)(lVar10 + 0x20);
      while ((uVar13 & 4) != 0) {
        *(uint *)(lVar10 + 0x20) = uVar13 | 8;
        sx_xunlock(DAT_ffffffff8277e218,0,0);
        ipmi_sleep_e322f0(*(undefined8 *)(local_60 + 0x28),*(undefined8 *)(local_60 + 0x28),0x2000,
                          "IpmClDs",DAT_ffffffff83b603d0,0,0x100);
        sx_xlock(DAT_ffffffff8277e218,0,0,0);
        sx_xlock(*(undefined8 *)(local_60 + 0x28),0,0,0);
        puVar1 = (uint *)(*(long *)(local_60 + 0x28) + 0x20);
        *puVar1 = *puVar1 & 0xfffffff7;
        lVar10 = *(long *)(local_60 + 0x28);
        uVar13 = *(uint *)(lVar10 + 0x20);
      }
      bVar5 = true;
      if ((uVar13 & 0x12000000) == 0) {
        bVar6 = false;
      }
      else {
        unaff_R15 = *(long **)(DAT_ffffffff8277e218 + 0x38);
        if (unaff_R15 != (long *)0x0) {
          do {
            if ((((int)unaff_R15[3] == *(int *)(local_60 + 8)) &&
                (*(int *)((long)unaff_R15 + 0x1c) == *(int *)(local_60 + 0x20))) &&
               ((*(int *)((long)unaff_R15 + 0x4c) == -1 ||
                ((*(uint *)((long)unaff_R15 + 0x14) & 0x500) != 0)))) {
              *(uint *)((long)unaff_R15 + 0x14) = *(uint *)((long)unaff_R15 + 0x14) & 0xfffffffe;
              lVar10 = *unaff_R15;
              if (lVar10 == 0) {
                if (*(long **)unaff_R15[1] != unaff_R15) {
LAB_ffffffff80c7f877:
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a017c0
                            (0xffffffff80c7f877,unaff_R15,(undefined8 *)unaff_R15[1],
                             *(undefined8 *)unaff_R15[1]);
                  puVar12 = (undefined8 *)unaff_R15[1];
                  uVar11 = 0x38;
                  goto LAB_ffffffff80c7f8fe;
                }
                *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)unaff_R15[1];
              }
              else {
                if (*(long **)(lVar10 + 8) != unaff_R15) {
                  FUN_ffffffff80a01050();
                  FUN_ffffffff80a01880
                            (0xffffffff80c7f8a4,unaff_R15,*unaff_R15,*(undefined8 *)(*unaff_R15 + 8)
                             ,unaff_R15);
                  lVar10 = *unaff_R15;
                  uVar11 = 0x34;
                  goto LAB_ffffffff80c7f93a;
                }
                if (*(long **)unaff_R15[1] != unaff_R15) goto LAB_ffffffff80c7f877;
                *(undefined8 **)(lVar10 + 8) = (undefined8 *)unaff_R15[1];
              }
              bVar6 = true;
              bVar5 = false;
              *(long *)unaff_R15[1] = *unaff_R15;
              *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
              goto LAB_ffffffff80c7f2ca;
            }
            unaff_R15 = (long *)*unaff_R15;
          } while (unaff_R15 != (long *)0x0);
        }
        unaff_R15 = (long *)0x0;
        bVar6 = false;
      }
LAB_ffffffff80c7f2ca:
      lVar10 = *(long *)(local_60 + 0x28);
      uVar13 = *(uint *)(lVar10 + 0x20);
      if (*(long *)(lVar10 + 0x460) == 0) {
        *(uint *)(lVar10 + 0x20) = uVar13 & 0xffffff | 0x20000000;
        FUN_ffffffff8074bda0(*(undefined8 *)(local_60 + 0x28));
        FUN_ffffffff8074be60(*(undefined8 *)(local_60 + 0x28));
        if (!bVar5) {
          FUN_ffffffff80e329f0(unaff_R15);
        }
      }
      else {
        if ((uVar13 & 0xffff0004) != 0x10020000) {
          printf("[IPMIMGR](%d):ERROR: ",0x2f8);
          printf("[0x%08x] destroyClient(%s), unexpected connection status?(0x%08x)\n",
                 *(undefined4 *)(*in_GS_OFFSET + 0x9c),&local_58,
                 *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20));
          lVar10 = *(long *)(local_60 + 0x28);
          uVar13 = *(uint *)(lVar10 + 0x20);
        }
        if ((uVar13 & 0x40) != 0) {
          FUN_ffffffff80e329f0();
          lVar10 = *(long *)(local_60 + 0x28);
          uVar13 = *(uint *)(lVar10 + 0x20);
        }
        *(uint *)(lVar10 + 0x20) = uVar13 & 0xffffff | 0x20000000;
        FUN_ffffffff8074be60(*(undefined8 *)(local_60 + 0x28));
      }
      sx_xunlock(*(undefined8 *)(local_60 + 0x28),0,0);
      sx_xunlock(DAT_ffffffff8277e218,0,0);
      LOCK();
      piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
      iVar8 = *piVar2;
      *piVar2 = *piVar2 + -1;
      UNLOCK();
      if (iVar8 == -0x7fffffff) {
        FUN_ffffffff808c3e40();
      }
      goto LAB_ffffffff80c7f6c7;
    }
    uVar17 = 0;
    ipmi_release_kid(param_1 & 0xffffffff,0x8004,0);
    local_90 = 0x30002;
    iVar18 = -1;
    uVar16 = 0xffffffff;
  }
  else {
    lVar10 = *in_GS_OFFSET;
    FUN_ffffffff80e2b5f0(lVar10,0x2702,0xffffffff,uVar15,0xffffffff,0,0,0,&local_58);
    iVar9 = FUN_ffffffff80d2f940();
    pcVar4 = DAT_ffffffff83e369a0;
    if ((iVar9 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff827acf30,DAT_ffffffff83e369a0);
      }
      (*pcVar4)(8,2,0x2702,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                (ulong)(uint)(iVar14 << 0x10) + 0xffff0000ffff,0,0);
    }
    sx_xlock(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar3 = *(long *)(local_60 + 0x28);
    if ((*(byte *)(lVar3 + 0x23) & 0x11) != 0) {
      sx_xunlock(lVar3,0,0);
      goto LAB_ffffffff80c7edda;
    }
    if (*(long *)(lVar3 + 0x460) == 0) {
      iVar18 = -1;
    }
    else {
      iVar18 = *(int *)(*(long *)(lVar3 + 0x460) + 8);
    }
    uVar16 = (ulong)*(uint *)(lVar3 + 0x38);
    printf("[IPMIMGR](%d):ERROR: ",0x21a);
    printf("[0x%08x] destroyClient(0x%08x), sessionKid(0x%08x) flags=0x%08x\n",
           *(undefined4 *)(lVar10 + 0x9c),uVar15,iVar18,
           *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20));
    uVar17 = *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20);
    sx_xunlock(*(long *)(local_60 + 0x28),0,0);
    iVar9 = 0x10;
    local_90 = 0x30001;
  }
  local_70 = 0;
  ipmi_release_kid(uVar15,0x8004,0);
  goto joined_r0xffffffff80c7f7a8;
  while (unaff_R15 = (long *)*unaff_R15, unaff_R15 != (long *)0x0) {
LAB_ffffffff80c7f428:
    if ((((int)unaff_R15[3] == *(int *)(local_60 + 8)) &&
        (*(int *)((long)unaff_R15 + 0x1c) == *(int *)(local_60 + 0x20))) &&
       ((*(int *)((long)unaff_R15 + 0x4c) == -1 ||
        ((*(uint *)((long)unaff_R15 + 0x14) & 0x500) != 0)))) {
      *(uint *)((long)unaff_R15 + 0x14) = *(uint *)((long)unaff_R15 + 0x14) & 0xfffffffe;
      lVar10 = *unaff_R15;
      if (lVar10 == 0) {
        if (*(long **)unaff_R15[1] != unaff_R15) goto LAB_ffffffff80c7f8d3;
        *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)unaff_R15[1];
      }
      else {
        if (*(long **)(lVar10 + 8) != unaff_R15) {
          FUN_ffffffff80a01050();
          FUN_ffffffff80a01880
                    (0xffffffff80c7f90d,unaff_R15,*unaff_R15,*(undefined8 *)(*unaff_R15 + 8),
                     unaff_R15);
          lVar10 = *unaff_R15;
          uVar11 = 0x2c;
LAB_ffffffff80c7f93a:
          FUN_ffffffff80ec8050
                    (uVar11,
                     "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                     ,unaff_R15,lVar10,*(undefined8 *)(lVar10 + 8),unaff_R15);
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        if (*(long **)unaff_R15[1] != unaff_R15) {
LAB_ffffffff80c7f8d3:
          FUN_ffffffff80a01050();
          FUN_ffffffff80a017c0
                    (0xffffffff80c7f8d3,unaff_R15,(undefined8 *)unaff_R15[1],
                     *(undefined8 *)unaff_R15[1]);
          puVar12 = (undefined8 *)unaff_R15[1];
          uVar11 = 0x30;
LAB_ffffffff80c7f8fe:
          FUN_ffffffff80ec8050
                    (uVar11,"Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                     unaff_R15,puVar12,*puVar12);
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        *(undefined8 **)(lVar10 + 8) = (undefined8 *)unaff_R15[1];
      }
      bVar6 = true;
      bVar5 = false;
      *(long *)unaff_R15[1] = *unaff_R15;
      *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
      lVar10 = *(long *)(local_60 + 0x28);
      goto LAB_ffffffff80c7f48a;
    }
  }
LAB_ffffffff80c7f47f:
  unaff_R15 = (long *)0x0;
  bVar6 = false;
LAB_ffffffff80c7f48a:
  if ((*(long *)(lVar10 + 0x198) == 0) || (*(long *)(lVar10 + 0x460) == 0)) {
    if (((*(uint *)(lVar10 + 0x20) & 0x1a000000) == 0) ||
       ((*(uint *)(lVar10 + 0x20) & 0x10000) == 0)) {
      printf("[IPMIMGR](%d):ERROR: ",0x285);
      printf("[0x%08x] destroyClient(%s), unexpected connection status?(0x%08x)\n",
             *(undefined4 *)(*in_GS_OFFSET + 0x9c),&local_58,
             *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20));
      lVar10 = *(long *)(local_60 + 0x28);
    }
    FUN_ffffffff8074b520(local_68,lVar10);
    *(int *)(local_68 + 0x70) = *(int *)(local_68 + 0x70) + -1;
    lVar10 = *(long *)(local_60 + 0x28);
    uVar13 = *(uint *)(lVar10 + 0x20);
    if ((~uVar13 & 0x10000040) == 0) {
      FUN_ffffffff80e329f0();
      lVar10 = *(long *)(local_60 + 0x28);
      uVar13 = *(uint *)(lVar10 + 0x20);
    }
    *(uint *)(lVar10 + 0x20) = uVar13 & 0xffffff | 0x20000000;
    FUN_ffffffff8074bda0(*(undefined8 *)(local_60 + 0x28));
  }
  else {
    if ((*(byte *)(lVar10 + 0x22) & 2) == 0) {
      printf("[IPMIMGR](%d):ERROR: ",0x26d);
      printf("[0x%08x] destroyClient(%s), unexpected connection status?(0x%08x)\n",
             *(undefined4 *)(*in_GS_OFFSET + 0x9c),&local_58,
             *(undefined4 *)(*(long *)(local_60 + 0x28) + 0x20));
    }
    *(int *)(local_68 + 0x70) = *(int *)(local_68 + 0x70) + -1;
    *(undefined1 *)(*(long *)(local_60 + 0x28) + 0x23) = 0x20;
    FUN_ffffffff809ce860(*(undefined8 *)(local_60 + 0x28),0,0);
  }
  FUN_ffffffff8074be60(*(undefined8 *)(local_60 + 0x28));
  if (bVar5) {
    sx_xunlock(*(undefined8 *)(local_60 + 0x28),0,0);
    sx_xunlock(local_68 + 0x28,0,0);
    sx_xunlock(DAT_ffffffff8277e218,0,0);
    LOCK();
    piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar8 = *piVar2;
    *piVar2 = *piVar2 + -1;
    UNLOCK();
    if (iVar8 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
  }
  else {
    FUN_ffffffff80e329f0(unaff_R15);
    sx_xunlock(*(undefined8 *)(local_60 + 0x28),0,0);
    sx_xunlock(local_68 + 0x28,0,0);
    sx_xunlock(DAT_ffffffff8277e218,0,0);
    LOCK();
    piVar2 = (int *)(*in_GS_OFFSET + 0x5a8);
    iVar8 = *piVar2;
    *piVar2 = *piVar2 + -1;
    UNLOCK();
    if (iVar8 == -0x7fffffff) {
      FUN_ffffffff808c3e40();
    }
    if (((((int)unaff_R15[9] != -1) && ((*(byte *)((long)unaff_R15 + 0x15) & 4) == 0)) &&
        (*(int *)((long)unaff_R15 + 0x4c) == -1)) &&
       (lVar10 = FUN_ffffffff80d92440(local_68,(int)unaff_R15[2]), lVar10 != 0)) {
      FUN_ffffffff80d917a0(lVar10);
    }
  }
  ipmi_release_kid(uVar16,0x8001,0);
LAB_ffffffff80c7f6c7:
  if (iVar9 != -1) {
    FUN_ffffffff805a8500(iVar9,*(undefined4 *)(local_60 + 0x10));
  }
  if (iVar18 != -1) {
    lVar10 = ipmi_event_alloc();
    *(undefined4 *)(lVar10 + 0x10) = 0x20;
    *(int *)(lVar10 + 0x18) = iVar18;
    iVar9 = FUN_ffffffff80d922b0(uVar16,lVar10,uVar17);
    if (iVar9 != 0) {
      FUN_ffffffff80d917a0(lVar10);
    }
  }
  ipmi_release_kid(uVar15,0x8004,0);
  if (bVar6) {
    lVar10 = unaff_R15[0xe];
    if (lVar10 != 0) {
      uVar11 = chanbuf_7cc0(lVar10);
      chanbuf_free_7b90(lVar10,uVar11);
      FUN_ffffffff805a7920(unaff_R15[0xe]);
      uma_zfree(DAT_ffffffff8277e230,unaff_R15[0xe],0);
      unaff_R15[0xe] = 0;
    }
    uma_zfree(DAT_ffffffff8277e228,unaff_R15,0);
  }
  uVar17 = 0;
  local_70 = 0;
  iVar9 = 0;
joined_r0xffffffff80c7f7a8:
  if (param_3 == 0) {
    if (iVar9 != 2) {
      iVar7 = iVar9 + -0x7ffe0000;
      if (iVar9 == 0) {
        iVar7 = 0;
      }
      FUN_ffffffff80e2b800
                (param_2,10000,uVar16,uVar15,iVar18,iVar7,*(undefined4 *)(param_2 + 0x36c),0,
                 &local_58);
      iVar8 = FUN_ffffffff80d2f940();
      pcVar4 = DAT_ffffffff83e369a0;
      if ((iVar8 != 0) && (DAT_ffffffff82ef1010 != 0)) {
        if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                -(long)DAT_ffffffff83e369a0 << 0x3d)) {
          FUN_ffffffff80658740(&DAT_ffffffff827acf70,DAT_ffffffff83e369a0);
        }
        (*pcVar4)(8,2,10000,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                  uVar16 & 0xffff | CONCAT44(iVar18,iVar14 << 0x10) & 0xffffffffffff,
                  CONCAT44(*(undefined4 *)(param_2 + 0x36c),iVar7),0);
      }
    }
  }
  else {
    uVar13 = iVar9 + 0x80020000;
    if (iVar9 == 0) {
      uVar13 = 0;
    }
    FUN_ffffffff80e2b5f0(*in_GS_OFFSET,0x2703,uVar16,uVar15,iVar18,uVar13,local_90,uVar17,&local_58)
    ;
    iVar8 = FUN_ffffffff80d2f940();
    pcVar4 = DAT_ffffffff83e369a0;
    if ((iVar8 != 0) && (DAT_ffffffff82ef1010 != 0)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
              -(long)DAT_ffffffff83e369a0 << 0x3d)) {
        FUN_ffffffff80658740(&DAT_ffffffff827acf50,DAT_ffffffff83e369a0);
      }
      (*pcVar4)(8,2,0x2703,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                uVar16 & 0xffff | CONCAT44(iVar18,iVar14 << 0x10) & 0xffffffffffff,
                (ulong)uVar13 | local_90 << 0x20,uVar17);
    }
    if ((iVar7 != 0) &&
       (lVar10 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar10 + 8) + 0x5d4))) {
      printf("[IPMIMGR](%d): ",0xc2);
      printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
             *(undefined4 *)(lVar10 + 0x9c),lVar10 + 0x294,local_70,local_90,uVar17);
      FUN_ffffffff80eccfe0(lVar10,local_70);
    }
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar9;
}

