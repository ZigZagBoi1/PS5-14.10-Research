// free @ ffffffff80e34e80  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: manual */

void free(void *__ptr)

{
  char cVar1;
  int iVar2;
  long *plVar3;
  code *pcVar4;
  uint uVar5;
  undefined8 uVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long in_RSI;
  ulong uVar10;
  long in_GS_OFFSET;
  
  if (__ptr == (void *)0x0) {
    return;
  }
  uVar6 = pmap_kextract();
  lVar7 = vm_phys_paddr_to_vm_page(uVar6);
  cVar1 = *(char *)(lVar7 + 0x6b);
  uVar10 = (ulong)__ptr & 0xffffffffffffc000;
  uVar6 = pmap_kextract(uVar10);
  lVar7 = PHYS_TO_VM_PAGE(uVar6);
  plVar3 = *(long **)(lVar7 + 8);
  if (plVar3 == (long *)0x0) {
    maybe___rw_wunlock_hard();
    maybe__rm_wunlock(0xffffffff80e34f8a,__ptr,uVar10);
    maybe_panic(3,"free: address %p(%p) has not been allocated.\n",__ptr,uVar10);
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  if ((*(byte *)((long)plVar3 + 0x4a) & 0x20) == 0) {
    uVar10 = (ulong)*(uint *)(*plVar3 + 0x80);
    uma_zfree(*(undefined8 *)(*plVar3 + 0x50),__ptr);
  }
  else {
    uVar10 = plVar3[1];
    FUN_ffffffff80646f80();
  }
  critical_enter();
  lVar7 = *(long *)(in_RSI + 0x18);
  if (cVar1 == '\n') {
    uVar5 = *(uint *)(in_GS_OFFSET + 0x34);
    lVar9 = 0x1010;
  }
  else {
    uVar5 = *(uint *)(in_GS_OFFSET + 0x34);
    lVar9 = 0x10;
  }
  lVar9 = lVar9 + lVar7;
  lVar8 = (ulong)uVar5 * 0x40;
  plVar3 = (long *)(lVar8 + 8 + lVar9);
  *plVar3 = *plVar3 + uVar10;
  plVar3 = (long *)(lVar8 + 0x18 + lVar9);
  *plVar3 = *plVar3 + 1;
  pcVar4 = DAT_ffffffff8400b458;
  if ((DAT_ffffffff8400b458 != (code *)0x0) && (iVar2 = *(int *)(lVar7 + 4), iVar2 != 0)) {
    if (DAT_ffffffff8400b458 != (code *)&LAB_ffffffff80475a60) {
      acl_free(&DAT_ffffffff82e3c8d0,DAT_ffffffff8400b458,lVar7,lVar9 + lVar8);
    }
    (*pcVar4)(iVar2);
  }
  critical_exit();
  return;
}

