// named_add_ba4310 @ ffffffff80ba4310  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 named_add_ba4310(byte *param_1,long param_2,short param_3)

{
  long *plVar1;
  long lVar2;
  byte bVar3;
  int iVar4;
  long *__ptr;
  byte *pbVar5;
  uint uVar6;
  long *plVar7;
  
  __ptr = malloc(0x28);
  maybe_vm_page_lookup(&DAT_ffffffff83de5a78,0,0);
  if (*param_1 == 0) {
    uVar6 = 0x1505;
  }
  else {
    uVar6 = 0x1505;
    bVar3 = *param_1;
    pbVar5 = param_1;
    do {
      pbVar5 = pbVar5 + 1;
      uVar6 = (uint)bVar3 + uVar6 * 0x21;
      bVar3 = *pbVar5;
    } while (*pbVar5 != 0);
  }
  plVar7 = *(long **)(DAT_ffffffff83de5a80 + (ulong)(DAT_ffffffff83de5a88 & uVar6) * 8);
  plVar1 = (long *)(DAT_ffffffff83de5a80 + (ulong)(DAT_ffffffff83de5a88 & uVar6) * 8);
  if (plVar7 == (long *)0x0) {
    *(uint *)(__ptr + 4) = uVar6;
    __ptr[3] = (long)param_1;
    __ptr[2] = param_2;
    *(short *)((long)__ptr + 0x24) = param_3;
    *__ptr = 0;
  }
  else {
    do {
      if (((*(uint *)(plVar7 + 4) == uVar6) && (*(short *)((long)plVar7 + 0x24) == param_3)) &&
         (iVar4 = strcmp(plVar7[3],param_1), iVar4 == 0)) {
        iVar4 = FUN_ffffffff809e4ac0(&DAT_ffffffff83de5a78);
        if (iVar4 == 0) {
          _rw_runlock_cookie(&DAT_ffffffff83de5a78,0,0);
        }
        else {
          _rw_wunlock_cookie();
        }
        free(__ptr);
        return 1;
      }
      plVar7 = (long *)*plVar7;
    } while (plVar7 != (long *)0x0);
    lVar2 = *plVar1;
    *(uint *)(__ptr + 4) = uVar6;
    __ptr[3] = (long)param_1;
    __ptr[2] = param_2;
    *(short *)((long)__ptr + 0x24) = param_3;
    *__ptr = lVar2;
    if (lVar2 != 0) {
      *(long **)(lVar2 + 8) = __ptr;
    }
  }
  *plVar1 = (long)__ptr;
  __ptr[1] = (long)plVar1;
  iVar4 = FUN_ffffffff809e4ac0(&DAT_ffffffff83de5a78);
  if (iVar4 == 0) {
    _rw_runlock_cookie(&DAT_ffffffff83de5a78,0,0);
  }
  else {
    _rw_wunlock_cookie();
  }
  return 0;
}

