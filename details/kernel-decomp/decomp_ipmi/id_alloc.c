// id_alloc @ ffffffff805a24d0  (PS5 kernel 14.22, Ghidra decompilation)


uint id_alloc(long param_1,long *param_2)

{
  short sVar1;
  int iVar2;
  long lVar3;
  code *pcVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  void *pvVar8;
  uint uVar9;
  long lVar10;
  long lVar11;
  long *in_GS_OFFSET;
  undefined8 local_48;
  long local_40;
  long local_38;
  
  lVar11 = param_1 + 0x218;
  local_38 = __stack_chk_guard;
  mtx_lock_flags(lVar11,0,0,0);
  iVar5 = *(int *)(param_1 + 0x220);
  uVar6 = *(uint *)(param_1 + 0x224);
  uVar9 = iVar5 * 0x80;
  if ((int)(uVar9 - 1) < (int)uVar6) {
    do {
      iVar2 = *(int *)(param_1 + 0x228);
      mtx_unlock_flags(lVar11,0,0,0);
      if (iVar2 < (int)(uVar9 + 0x80)) {
        iVar5 = FUN_ffffffff807add20();
        uVar9 = 0xffffffff;
        if (((iVar5 == 0) || (*(long *)(*(long *)(*in_GS_OFFSET + 8) + 0x580) == 0)) ||
           (uVar6 = FUN_ffffffff80c0d580(), uVar6 < 0x10000)) goto LAB_ffffffff805a299c;
        lVar11 = *in_GS_OFFSET;
        printf("[idtable] Exceed the limit: %s(%d) %s(%d)\n",lVar11 + 0x294,
               *(undefined4 *)(lVar11 + 0x9c),*(long *)(lVar11 + 8) + 0x5e4,
               *(undefined4 *)(*(long *)(lVar11 + 8) + 0xbc));
        printf("backtrace:\n");
        local_40 = *(long *)(*(long *)(lVar11 + 0x460) + 0x40);
        if (local_40 == 0) goto LAB_ffffffff805a299c;
        uVar6 = 0;
        goto LAB_ffffffff805a2870;
      }
      puVar7 = malloc(0x1800);
      pvVar8 = malloc(0x20);
      *puVar7 = pvVar8;
      sx_init_flags(pvVar8,param_1 + 0x250,0);
      mtx_lock_flags(lVar11,0,0,0);
      if (*(int *)(param_1 + 0x220) == iVar5) {
        *(undefined2 *)((long)puVar7 + 0x26) = 2;
        puVar7[3] = *in_GS_OFFSET;
        *(uint *)(param_1 + 0x224) = uVar9 | 1;
        *(int *)(param_1 + 0x22c) = *(int *)(param_1 + 0x22c) + 1;
        *(undefined8 **)(param_1 + (long)iVar5 * 8) = puVar7;
        *(int *)(param_1 + 0x220) = *(int *)(param_1 + 0x220) + 1;
        mtx_unlock_flags(lVar11,0,0,0);
        FUN_ffffffff80e78f30(*puVar7,0,0,0);
        mtx_lock_flags(lVar11,0,0,0);
        *(undefined2 *)((long)puVar7 + 0x26) = 3;
        mtx_unlock_flags(lVar11,0,0,0);
        puVar7[1] = 0;
        puVar7[2] = 0;
        *(undefined2 *)(puVar7 + 4) = 0;
        *(undefined2 *)(puVar7 + 5) = 0;
        *param_2 = (long)puVar7;
        goto LAB_ffffffff805a299c;
      }
      mtx_unlock_flags(lVar11,0,0,0);
      free((void *)*puVar7);
      free(puVar7);
      mtx_lock_flags(lVar11,0,0,0);
      iVar5 = *(int *)(param_1 + 0x220);
      uVar6 = *(uint *)(param_1 + 0x224);
      uVar9 = iVar5 * 0x80;
    } while ((int)(uVar9 - 1) < (int)uVar6);
  }
  uVar9 = uVar6 + 0x7f;
  if (-1 < (int)uVar6) {
    uVar9 = uVar6;
  }
  lVar3 = *(long *)(param_1 + (long)((int)uVar9 >> 7) * 8);
  lVar10 = (long)((int)uVar6 % 0x80) * 0x30;
  puVar7 = (undefined8 *)(lVar3 + lVar10);
  sVar1 = *(short *)(lVar3 + 0x26 + lVar10);
  if (sVar1 == 1) {
    *(uint *)(param_1 + 0x224) = (uint)*(ushort *)((long)puVar7 + 0x24);
    *(int *)(param_1 + 0x22c) = *(int *)(param_1 + 0x22c) + 1;
    *(undefined2 *)((long)puVar7 + 0x26) = 2;
    puVar7[3] = *in_GS_OFFSET;
    mtx_unlock_flags(lVar11,0,0,0);
    FUN_ffffffff80e78f30(*puVar7,0,0,0);
    mtx_lock_flags(lVar11,0,0,0);
    *(undefined2 *)((long)puVar7 + 0x26) = 3;
    mtx_unlock_flags(lVar11,0,0,0);
    puVar7[1] = 0;
    puVar7[2] = 0;
    *(undefined2 *)(puVar7 + 4) = 0;
  }
  else {
    if (sVar1 != 0) {
      mtx_unlock_flags(lVar11,0,0,0);
      printf("id_alloc: invalid id %d\n",uVar6);
      uVar9 = 0xffffffff;
      goto LAB_ffffffff805a299c;
    }
    *(uint *)(param_1 + 0x224) = uVar6 + 1;
    *(int *)(param_1 + 0x22c) = *(int *)(param_1 + 0x22c) + 1;
    *(undefined2 *)((long)puVar7 + 0x26) = 2;
    puVar7[3] = *in_GS_OFFSET;
    mtx_unlock_flags(lVar11,0,0,0);
    pvVar8 = malloc(0x20);
    *puVar7 = pvVar8;
    sx_init_flags(pvVar8,param_1 + 0x250,0);
    FUN_ffffffff80e78f30(*puVar7,0,0,0);
    mtx_lock_flags(lVar11,0,0,0);
    *(undefined2 *)((long)puVar7 + 0x26) = 3;
    mtx_unlock_flags(lVar11,0,0,0);
    puVar7[1] = 0;
    puVar7[2] = 0;
    *(undefined2 *)(puVar7 + 4) = 0;
    *(undefined2 *)(puVar7 + 5) = 0;
  }
  *param_2 = (long)puVar7;
  uVar9 = (*(int *)(puVar7 + 5) << 0xd | uVar6) & 0xffff;
LAB_ffffffff805a299c:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return uVar9;
LAB_ffffffff805a2870:
  lVar11 = local_40 + 8;
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
  iVar5 = copyin(lVar11,&local_48,8);
  if (iVar5 != 0) goto LAB_ffffffff805a299c;
  printf("\t%016lx\n",local_48);
  lVar11 = local_40;
  FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
  iVar5 = copyin(lVar11,&local_40,8);
  if (((iVar5 != 0) || (6 < uVar6)) || (uVar6 = uVar6 + 1, local_40 == 0))
  goto LAB_ffffffff805a299c;
  goto LAB_ffffffff805a2870;
}

