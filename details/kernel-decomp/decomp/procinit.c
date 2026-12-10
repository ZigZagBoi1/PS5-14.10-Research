// procinit @ ffffffff807446e0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 * procinit(void)

{
  code *pcVar1;
  int iVar2;
  undefined8 *puVar3;
  long lVar4;
  long *plVar5;
  long *plVar6;
  undefined8 *puVar7;
  
  sx_init_flags(&allproc_lock,&UNK_ffffffff81509e54,0);
  sx_init_flags(&proctree_lock,&UNK_ffffffff81593147,0);
  func_0xffffffff806d0c80(0xffffffff837c9e20,&UNK_ffffffff815539d3,0,0);
  _allproc = 0;
  _DAT_ffffffff837c9e28 = 0;
  iVar2 = _DAT_ffffffff83b6043c + 3;
  if (-1 < _DAT_ffffffff83b6043c) {
    iVar2 = _DAT_ffffffff83b6043c;
  }
  _DAT_ffffffff837c9e38 =
       func_0xffffffff80e670f0(iVar2 >> 2,0xffffffff81d12300,&DAT_ffffffff837c9e30);
  iVar2 = _DAT_ffffffff83b6043c + 3;
  if (-1 < _DAT_ffffffff83b6043c) {
    iVar2 = _DAT_ffffffff83b6043c;
  }
  _DAT_ffffffff837c9e48 = func_0xffffffff80e670f0(iVar2 >> 2,0xffffffff81d12300,0xffffffff837c9e40);
  iVar2 = func_0xffffffff808c3e20();
  _DAT_ffffffff837c9e50 =
       func_0xffffffff80643f40
                 (&UNK_ffffffff81593150,(long)iVar2,&UNK_ffffffff80470e58,&UNK_ffffffff804765a8,
                  &UNK_ffffffff80470158,&UNK_ffffffff80474168,7,0x420);
  func_0xffffffff806ab480();
  puVar3 = (undefined8 *)malloc(0x30,0xffffffff82446670,0x102);
  puVar3[5] = &UNK_ffffffff8046f748;
  puVar3[3] = 0;
  *(undefined4 *)(puVar3 + 2) = 10000;
  puVar3[4] = &UNK_ffffffff8151478e;
  mtx_lock_flags(0xffffffff83bda770,0,0,0);
  for (plVar6 = _DAT_ffffffff83bda778; plVar6 != (long *)0x0; plVar6 = (long *)plVar6[6]) {
    iVar2 = func_0xffffffff804736b0(&UNK_ffffffff81571072,*plVar6);
    if (iVar2 == 0) goto LAB_ffffffff8094bc6e;
  }
  mtx_unlock_flags(0xffffffff83bda770,0,0,0);
  lVar4 = func_0xffffffff80a41b80(&UNK_ffffffff81571072);
  plVar5 = (long *)malloc(lVar4 + 0x51,0xffffffff82446670,2);
  mtx_lock_flags(0xffffffff83bda770,0,0,0);
  for (plVar6 = _DAT_ffffffff83bda778; plVar6 != (long *)0x0; plVar6 = (long *)plVar6[6]) {
    iVar2 = func_0xffffffff804736b0(&UNK_ffffffff81571072,*plVar6);
    if (iVar2 == 0) {
      free(plVar5,0xffffffff82446670);
      goto LAB_ffffffff8094bc6e;
    }
  }
  plVar5[1] = 0;
  bzero(plVar5 + 2,0x20);
  *plVar5 = (long)(plVar5 + 10);
  func_0xffffffff80b67ac0(plVar5 + 10,&UNK_ffffffff81571072,lVar4 + 1);
  plVar5[6] = (long)_DAT_ffffffff83bda778;
  if (_DAT_ffffffff83bda778 == (long *)0x0) {
    _DAT_ffffffff83bda780 = plVar5 + 6;
  }
  else {
    _DAT_ffffffff83bda778[7] = (long)(plVar5 + 6);
  }
  _DAT_ffffffff83bda778 = plVar5;
  plVar5[7] = (long)&DAT_ffffffff83bda778;
  plVar6 = plVar5;
LAB_ffffffff8094bc6e:
  if ((*(byte *)(plVar6 + 1) & 1) == 0) {
    plVar6[8] = 0;
    plVar6[9] = (long)(plVar6 + 8);
    func_0xffffffff806d0c80(plVar6 + 5,&UNK_ffffffff81571072,&UNK_ffffffff814b90c0,0);
    *(undefined4 *)(plVar6 + 1) = 1;
  }
  mtx_unlock_flags(0xffffffff83bda770,0,0,0);
  mtx_lock_flags(plVar6 + 5,0,0,0);
  puVar7 = (undefined8 *)plVar6[8];
  do {
    if (puVar7 == (undefined8 *)0x0) {
      *puVar3 = 0;
      puVar7 = (undefined8 *)plVar6[9];
      puVar3[1] = puVar7;
      *puVar7 = puVar3;
      plVar6[9] = (long)puVar3;
LAB_ffffffff8094bd19:
      mtx_unlock_flags(plVar6 + 5,0,0,0);
      return puVar3;
    }
    if ((*(int *)(puVar7 + 2) != -1) && (*(int *)(puVar3 + 2) < *(int *)(puVar7 + 2))) {
      if (*(undefined8 **)puVar7[1] != puVar7) {
        func_0xffffffff80a01050();
        func_0xffffffff80a017c0
                  (0xffffffff8094bd39,puVar7,(undefined8 *)puVar7[1],*(undefined8 *)puVar7[1]);
        func_0xffffffff80ec8050
                  (3,&UNK_ffffffff815e9cb3,puVar7,(undefined8 *)puVar7[1],*(undefined8 *)puVar7[1]);
                    /* WARNING: Does not return */
        pcVar1 = (code *)invalidInstructionException();
        (*pcVar1)();
      }
      puVar3[1] = (undefined8 *)puVar7[1];
      *puVar3 = puVar7;
      *(undefined8 **)puVar7[1] = puVar3;
      puVar7[1] = puVar3;
      goto LAB_ffffffff8094bd19;
    }
    puVar7 = (undefined8 *)*puVar7;
  } while( true );
}

