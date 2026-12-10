// ipmi_free_kid @ ffffffff80816b80  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmi_free_kid(long param_1)

{
  int iVar1;
  code *pcVar2;
  uint uVar3;
  
  iVar1 = *(int *)(param_1 + 0xc);
  uma_zfree(DAT_ffffffff8392a0a0,*(undefined8 *)(param_1 + 0x18),0);
  uVar3 = iVar1 - 0x8001;
  if ((7 < uVar3) || ((0x8bU >> ((byte)uVar3 & 0x1f) & 1) == 0)) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00fa0(0xffffffff80816bd4,(long)iVar1);
    FUN_ffffffff80ec8050(4,"unexpected type(%d)\n",iVar1);
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  uma_zfree(*(undefined8 *)(&PTR_DAT_ffffffff810b5700)[uVar3],param_1,0);
  return 0;
}

