// named_del_ba44b0 @ ffffffff80ba44b0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 named_del_ba44b0(byte *param_1,long param_2,short param_3)

{
  code *pcVar1;
  long *__ptr;
  byte bVar2;
  int iVar3;
  long *plVar4;
  byte *pbVar5;
  long lVar6;
  uint uVar7;
  
  maybe_vm_page_lookup(&DAT_ffffffff83de5a78,0,0);
  if (*param_1 == 0) {
    uVar7 = 0x1505;
  }
  else {
    uVar7 = 0x1505;
    bVar2 = *param_1;
    pbVar5 = param_1;
    do {
      pbVar5 = pbVar5 + 1;
      uVar7 = (uint)bVar2 + uVar7 * 0x21;
      bVar2 = *pbVar5;
    } while (*pbVar5 != 0);
  }
  plVar4 = *(long **)(DAT_ffffffff83de5a80 + (ulong)(DAT_ffffffff83de5a88 & uVar7) * 8);
  do {
    __ptr = plVar4;
    if (__ptr == (long *)0x0) {
      iVar3 = FUN_ffffffff809e4ac0(&DAT_ffffffff83de5a78);
      if (iVar3 == 0) {
        _rw_runlock_cookie(&DAT_ffffffff83de5a78,0,0);
      }
      else {
        _rw_wunlock_cookie();
      }
      return 0xffffffff;
    }
    plVar4 = (long *)*__ptr;
  } while ((((*(uint *)(__ptr + 4) != uVar7) || (*(short *)((long)__ptr + 0x24) != param_3)) ||
           (__ptr[2] != param_2)) || (iVar3 = strcmp(__ptr[3],param_1), iVar3 != 0));
  lVar6 = *__ptr;
  if (lVar6 == 0) {
    plVar4 = (long *)__ptr[1];
    if ((long *)*plVar4 != __ptr) goto LAB_ffffffff80ba45fd;
    lVar6 = 0;
  }
  else {
    if (*(long **)(lVar6 + 8) != __ptr) {
      maybe___rw_wunlock_hard();
      maybe_softdep_flushworklist(0xffffffff80ba4639,__ptr,*__ptr,*(undefined8 *)(*__ptr + 8),__ptr)
      ;
      maybe_panic(3,
                  "Bad link in \"entry\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                  ,__ptr,*__ptr,*(undefined8 *)(*__ptr + 8),__ptr);
                    /* WARNING: Does not return */
      pcVar1 = (code *)invalidInstructionException();
      (*pcVar1)();
    }
    if (*(long **)__ptr[1] != __ptr) {
LAB_ffffffff80ba45fd:
      maybe___rw_wunlock_hard();
      FUN_ffffffff80a017c0(0xffffffff80ba45fd,__ptr,(undefined8 *)__ptr[1],*(undefined8 *)__ptr[1]);
      maybe_panic(7,"Bad link in \"entry\", elm != prev->next, elm=%p elm->prev=%p *elm->prev=%p",
                  __ptr,(undefined8 *)__ptr[1],*(undefined8 *)__ptr[1]);
                    /* WARNING: Does not return */
      pcVar1 = (code *)invalidInstructionException();
      (*pcVar1)();
    }
    *(undefined8 **)(lVar6 + 8) = (undefined8 *)__ptr[1];
    lVar6 = *__ptr;
    plVar4 = (long *)__ptr[1];
  }
  *plVar4 = lVar6;
  free(__ptr);
  return 0;
}

