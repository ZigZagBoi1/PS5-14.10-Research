// kern_bindat_7395d0 @ ffffffff807395d0  (PS5 kernel 14.22, Ghidra decompilation)


ulong kern_bindat_7395d0(long param_1,int param_2,undefined4 param_3,undefined1 *param_4)

{
  int *piVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  undefined8 uVar5;
  ulong uVar6;
  long *in_GS_OFFSET;
  undefined8 *local_50;
  undefined1 local_48 [16];
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar2 = *in_GS_OFFSET;
  if ((*(byte *)(lVar2 + 0xef) & 1) != 0) {
    audit_arg_fd(param_3);
    if ((*(byte *)(lVar2 + 0xef) & 1) != 0) {
      audit_arg_sockaddr(param_1,param_2,param_4);
    }
  }
  uVar5 = __cap_rights_init(0,local_48,0x200000040000000,0);
  uVar6 = FUN_ffffffff807387d0(param_1,param_3,uVar5,&local_50,0,0);
  if ((int)uVar6 == 0) {
    uVar5 = *local_50;
    iVar4 = FUN_ffffffff80d2f990();
    if (((iVar4 != 0) && ((*(byte *)(*(long *)(param_1 + 8) + 0x339) & 1) != 0)) &&
       ((*(byte *)(param_1 + 0xec) & 4) == 0)) {
      FUN_ffffffff8023f2e0("sockaddr",param_4,*param_4);
    }
    if (param_2 == -100) {
      uVar6 = FUN_ffffffff807110f0(uVar5,param_4,param_1);
    }
    else {
      uVar6 = FUN_ffffffff80711160(param_2,uVar5,param_4,param_1);
    }
    LOCK();
    piVar1 = (int *)(local_50 + 5);
    iVar4 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar4 == 1) {
      uVar6 = uVar6 & 0xffffffff;
      _fdrop(local_50,param_1);
    }
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar6;
}

