// sys_exit @ ffffffff80e12ff0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 sys_exit(long param_1,undefined4 *param_2)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  long *in_GS_OFFSET;
  
  lVar2 = *(long *)(param_1 + 8);
  lVar1 = lVar2 + 0x5e4;
  printf(&UNK_ffffffff814e68b3,*(undefined4 *)(lVar2 + 0xbc),lVar1,*param_2);
  iVar4 = func_0xffffffff804736b0(lVar1,&UNK_ffffffff8158ed49);
  if (iVar4 == 0) {
    if (param_1 == *in_GS_OFFSET) {
      printf(&UNK_ffffffff8155aa20,*(undefined4 *)(param_1 + 0x9c));
      printf(&UNK_ffffffff8153aa6a,param_1 + 0x294);
    }
    printf(&UNK_ffffffff8159a21e,*(undefined4 *)(lVar2 + 0xbc));
    printf(&UNK_ffffffff815ce277,lVar1);
    func_0xffffffff80c1e0d0(param_1);
    func_0xffffffff806fef80(param_1,1);
  }
  if ((*(byte *)(lVar2 + 0x464) & 1) != 0) {
    iVar4 = func_0xffffffff80cf4b80();
    if (iVar4 == 0) {
      iVar4 = func_0xffffffff80cf4bc0();
      if (iVar4 == 0) {
        func_0xffffffff80768b80(lVar2,0xc);
        return 0;
      }
    }
  }
  func_0xffffffff80ec8cf0(param_1);
  func_0xffffffff80e13100(param_1,*param_2,0);
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}

