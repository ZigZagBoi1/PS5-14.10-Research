// aio_queue_5bc880 @ ffffffff805bc880  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 aio_queue_5bc880(ulong param_1,int param_2,int param_3,long param_4,long param_5)

{
  long lVar1;
  int *piVar2;
  int iVar3;
  long lVar4;
  long *plVar5;
  long lVar6;
  code *pcVar7;
  long lVar8;
  int iVar9;
  undefined8 uVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  undefined4 uVar14;
  long *in_GS_OFFSET;
  undefined8 local_78;
  long local_58;
  long local_50;
  undefined1 local_48 [16];
  long local_38;
  
  uVar13 = 0;
  local_38 = __stack_chk_guard;
  lVar11 = (long)param_2;
  local_78 = 0x20000000000000e;
  lVar12 = lVar11 * 0x10 + param_5;
  lVar1 = param_5 + 0xd8 + lVar11 * 0x20;
  do {
    lVar4 = *(long *)(*(long *)(param_4 + 0x30) + uVar13 * 8);
    plVar5 = *(long **)(lVar4 + 0x10);
    local_50 = *plVar5;
    lVar6 = *in_GS_OFFSET;
    if (param_3 == 2) {
      if ((*(uint *)(*(long *)(lVar6 + 8) + 0x5d4) < 0x11090001) &&
         (*(uint *)(*(long *)(lVar6 + 8) + 0x5d8) < 0x8000000)) {
        uVar14 = (undefined4)plVar5[4];
        uVar10 = local_78;
LAB_ffffffff805bcb68:
        uVar10 = __cap_rights_init(0,local_48,0x400000000000080,uVar10,0);
        iVar9 = fget(lVar6,uVar14,uVar10,&local_58);
      }
      else {
        lVar8 = plVar5[4];
        uVar10 = __cap_rights_init(0,local_48,0x400000000000080,0x20000000000000e,0);
        iVar9 = maybe_fget_write(lVar6,(int)lVar8,uVar10,&local_58);
      }
      if (iVar9 == 0) goto LAB_ffffffff805bcb8c;
LAB_ffffffff805bca4c:
      *(undefined8 *)(lVar4 + 0x40) = 0;
      *(long *)(lVar4 + 0x30) = (long)iVar9;
LAB_ffffffff805bca5c:
      local_50 = 0;
    }
    else {
      if (param_3 != 1) {
        uVar10 = 0x16;
        break;
      }
      if ((*(uint *)(*(long *)(lVar6 + 8) + 0x5d4) < 0x11090001) &&
         (*(uint *)(*(long *)(lVar6 + 8) + 0x5d8) < 0x8000000)) {
        uVar14 = (undefined4)plVar5[4];
        uVar10 = 0x20000000000000d;
        goto LAB_ffffffff805bcb68;
      }
      lVar8 = plVar5[4];
      uVar10 = __cap_rights_init(0,local_48,0x400000000000080,0x20000000000000d,0);
      iVar9 = maybe_fget_read(lVar6,(int)lVar8,uVar10,&local_58);
      if (iVar9 != 0) goto LAB_ffffffff805bca4c;
LAB_ffffffff805bcb8c:
      lVar8 = local_58;
      if ((*(uint *)(local_58 + 0x24) & 3) == 0) {
        LOCK();
        piVar2 = (int *)(local_58 + 0x28);
        iVar9 = *piVar2;
        *piVar2 = *piVar2 + -1;
        UNLOCK();
        if (iVar9 == 1) {
          _fdrop(local_58,lVar6);
        }
        *(undefined8 *)(lVar4 + 0x30) = 0;
        *(undefined8 *)(lVar4 + 0x40) = 0;
        goto LAB_ffffffff805bca5c;
      }
      *(long *)(lVar4 + 0x40) = local_58;
      *(long *)(lVar6 + 0x5a0) = local_58;
      uVar10 = *(undefined8 *)(lVar6 + 0x140);
      pcVar7 = *(code **)(*(long *)(local_58 + 8) + 0x18);
      if (0x12 < ((ulong)((long)&LAB_ffffffff80470680 + -(long)pcVar7) >> 3 | -(long)pcVar7 << 0x3d)
         ) {
        acl_free(&DAT_ffffffff81cf6190,pcVar7);
      }
      iVar9 = (*pcVar7)(lVar8,0x80089169,&local_50,uVar10);
      *(undefined8 *)(lVar6 + 0x5a0) = 0;
      if (iVar9 != 0) goto LAB_ffffffff805bca5c;
    }
    *(long *)(lVar4 + 8) = local_50;
    mtx_lock_flags(lVar1,0,0,0);
    iVar9 = *(int *)(param_5 + 0x1d0 + lVar11 * 4);
    *(int *)(param_5 + 0x1d0 + lVar11 * 4) = iVar9 + 1;
    *(int *)(lVar4 + 4) = iVar9;
    iVar9 = *(int *)(param_5 + 0x170 + lVar11 * 4);
    iVar3 = *(int *)(param_5 + 0x1c0 + lVar11 * 4);
    if (((iVar3 == 0) || (local_50 == 0)) || (iVar9 < iVar3)) {
      *(undefined8 *)(lVar4 + 0x48) = 0;
      if (iVar3 < iVar9 || iVar9 == 0) {
        plVar5 = *(long **)(lVar12 + 0x48);
        *(long **)(lVar4 + 0x50) = plVar5;
        *plVar5 = lVar4;
        *(long *)(lVar12 + 0x48) = lVar4 + 0x48;
      }
      else {
        plVar5 = *(long **)(lVar12 + 0x88);
        *(long **)(lVar4 + 0x50) = plVar5;
        *plVar5 = lVar4;
        *(long *)(lVar12 + 0x88) = lVar4 + 0x48;
        *(undefined4 *)(lVar4 + 4) = 0;
        piVar2 = (int *)(param_5 + 0x1d0 + lVar11 * 4);
        *piVar2 = *piVar2 + -1;
      }
    }
    else {
      FUN_ffffffff805bd240(lVar4,param_2,local_50,param_5);
    }
    piVar2 = (int *)(param_5 + 0x1c0 + lVar11 * 4);
    *piVar2 = *piVar2 + 1;
    *(undefined4 *)(lVar4 + 0x38) = 1;
    uVar10 = 0;
    mtx_unlock_flags(lVar1,0,0,0);
    uVar13 = uVar13 + 1;
  } while ((param_1 & 0xffffffff) != uVar13);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar7 = (code *)invalidInstructionException();
    (*pcVar7)();
  }
  return uVar10;
}

