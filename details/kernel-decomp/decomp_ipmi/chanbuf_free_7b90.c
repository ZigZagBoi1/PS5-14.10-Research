// chanbuf_free_7b90 @ ffffffff805a7b90  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 chanbuf_free_7b90(long param_1,long *param_2)

{
  long lVar1;
  undefined8 *puVar2;
  code *pcVar3;
  undefined8 *puVar4;
  
  lVar1 = *param_2;
  if (lVar1 == 0) {
    if (*(long **)param_2[1] != param_2) goto LAB_ffffffff805a7c3f;
    *(undefined8 **)(param_1 + 8) = (undefined8 *)param_2[1];
  }
  else {
    if (*(long **)(lVar1 + 8) != param_2) {
      FUN_ffffffff80a01050();
      FUN_ffffffff80a01880
                (0xffffffff805a7c79,param_2,*param_2,*(undefined8 *)(*param_2 + 8),param_2);
      FUN_ffffffff80ec8050
                (0xc,
                 "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                 ,param_2,*param_2,*(undefined8 *)(*param_2 + 8),param_2);
                    /* WARNING: Does not return */
      pcVar3 = (code *)invalidInstructionException();
      (*pcVar3)();
    }
    if (*(long **)param_2[1] != param_2) {
LAB_ffffffff805a7c3f:
      FUN_ffffffff80a01050();
      FUN_ffffffff80a017c0
                (0xffffffff805a7c3f,param_2,(undefined8 *)param_2[1],*(undefined8 *)param_2[1]);
      FUN_ffffffff80ec8050
                (0x10,"Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                 param_2,(undefined8 *)param_2[1],*(undefined8 *)param_2[1]);
                    /* WARNING: Does not return */
      pcVar3 = (code *)invalidInstructionException();
      (*pcVar3)();
    }
    *(undefined8 **)(lVar1 + 8) = (undefined8 *)param_2[1];
  }
  *(long *)param_2[1] = *param_2;
  puVar4 = (undefined8 *)param_2[4];
  while (puVar4 != (undefined8 *)0x0) {
    puVar2 = (undefined8 *)*puVar4;
    uma_zfree(DAT_ffffffff836dfb58,puVar4,0);
    puVar4 = puVar2;
  }
  *(long *)(param_1 + 0x18) = *(long *)(param_1 + 0x18) - (ulong)((int)param_2[3] << 9 | 0x28);
  *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) - (int)param_2[3];
  *(int *)(param_1 + 0x10) = *(int *)(param_1 + 0x10) + -1;
  uma_zfree(DAT_ffffffff836dfb60,param_2,0);
  return 0;
}

