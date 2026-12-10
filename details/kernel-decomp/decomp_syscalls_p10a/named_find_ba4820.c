// named_find_ba4820 @ ffffffff80ba4820  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 named_find_ba4820(byte *param_1,short param_2,undefined8 *param_3)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  undefined8 *puVar4;
  
  maybe_vm_page_lookup(&DAT_ffffffff83de5a78,0,0);
  if (*param_1 == 0) {
    uVar3 = 0x1505;
  }
  else {
    uVar3 = 0x1505;
    bVar1 = *param_1;
    do {
      param_1 = param_1 + 1;
      uVar3 = (uint)bVar1 + uVar3 * 0x21;
      bVar1 = *param_1;
    } while (*param_1 != 0);
  }
  puVar4 = *(undefined8 **)(DAT_ffffffff83de5a80 + (ulong)(DAT_ffffffff83de5a88 & uVar3) * 8);
  while( true ) {
    if (puVar4 == (undefined8 *)0x0) {
      iVar2 = FUN_ffffffff809e4ac0(&DAT_ffffffff83de5a78);
      if (iVar2 == 0) {
        _rw_runlock_cookie(&DAT_ffffffff83de5a78,0,0);
      }
      else {
        _rw_wunlock_cookie();
      }
      return 0;
    }
    if (((*(uint *)(puVar4 + 4) == uVar3) && (*(short *)((long)puVar4 + 0x24) == param_2)) &&
       (iVar2 = strcmp(puVar4[3]), iVar2 == 0)) break;
    puVar4 = (undefined8 *)*puVar4;
  }
  *param_3 = puVar4[3];
  return puVar4[2];
}

