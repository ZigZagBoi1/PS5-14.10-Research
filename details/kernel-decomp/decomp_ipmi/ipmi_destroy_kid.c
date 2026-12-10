// ipmi_destroy_kid @ ffffffff80816fa0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmi_destroy_kid(undefined4 param_1,int param_2)

{
  int iVar1;
  code *pcVar2;
  int *piVar3;
  undefined8 uVar4;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  piVar3 = (int *)id_wlock(DAT_ffffffff8277e210,param_1,param_2,&local_40);
  uVar4 = 2;
  if (piVar3 != (int *)0x0) {
    if (piVar3[1] == 1) {
      id_unlock(local_40);
      uVar4 = 2;
    }
    else {
      iVar1 = piVar3[4];
      piVar3[1] = 1;
      if (*piVar3 == 0) {
        id_delete(DAT_ffffffff8277e210,param_1,local_40);
        ipmi_kid_count_dec(iVar1,param_2);
        id_unlock(local_40);
        switch(param_2) {
        case 0x8001:
          FUN_ffffffff80c7de10(piVar3);
          break;
        case 0x8002:
          FUN_ffffffff8049f8a0(piVar3);
          break;
        default:
          FUN_ffffffff80a01050();
          FUN_ffffffff80a00fa0(0xffffffff808170b8,(long)param_2);
          FUN_ffffffff80ec8050(0x14,"unexpected type(%d)\n",param_2);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        case 0x8004:
          FUN_ffffffff80c7de80(piVar3);
          break;
        case 0x8008:
          FUN_ffffffff805a8120(piVar3);
        }
        ipmi_free_kid(piVar3);
        uVar4 = 1;
      }
      else {
        id_unlock(local_40);
        uVar4 = 0;
      }
    }
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar4;
}

