// ipmi_release_kid @ ffffffff80817330  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmi_release_kid(int param_1,int param_2,byte param_3)

{
  int iVar1;
  code *pcVar2;
  int iVar3;
  int *piVar4;
  char *pcVar5;
  undefined8 uVar6;
  byte bVar7;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  piVar4 = (int *)id_wlock(DAT_ffffffff8277e210,param_1,param_2,&local_40);
  if (piVar4 == (int *)0x0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710(0xffffffff80817454,(long)param_1,(long)param_2);
    pcVar5 = "releaseIpmiCB(0x%08x, 0x%08x), ENOENT\n";
    uVar6 = 0x18;
  }
  else {
    if (*piVar4 != 0) {
      iVar1 = piVar4[4];
      bVar7 = 0;
      iVar3 = *piVar4 + -1;
      uVar6 = 0;
      *piVar4 = iVar3;
      if ((iVar3 == 0) && (bVar7 = 0, piVar4[1] == 1)) {
        id_delete(DAT_ffffffff8277e210,param_1,local_40);
        ipmi_kid_count_dec(iVar1,param_2);
        uVar6 = 1;
        bVar7 = 1;
      }
      id_unlock(local_40);
      if (((~bVar7 | param_3) & 1) == 0) {
        switch(param_2) {
        case 0x8001:
          FUN_ffffffff80c7de10(piVar4);
          break;
        case 0x8002:
          FUN_ffffffff8049f8a0(piVar4);
          break;
        default:
          FUN_ffffffff80a01050();
          FUN_ffffffff80a00fa0(0xffffffff808174c0,(long)param_2);
          FUN_ffffffff80ec8050(0x20,"unexpected type(%d)\n",param_2);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        case 0x8004:
          FUN_ffffffff80c7de80(piVar4);
          break;
        case 0x8008:
          FUN_ffffffff805a8120(piVar4);
        }
        ipmi_free_kid(piVar4);
      }
      if (__stack_chk_guard != local_38) {
        FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      return uVar6;
    }
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710(0xffffffff80817480,(long)param_1,(long)param_2);
    pcVar5 = "releaseIpmiCB(0x%08x, 0x%08x), refCount=0\n";
    uVar6 = 0x1c;
  }
  FUN_ffffffff80ec8050(uVar6,pcVar5,param_1,param_2);
                    /* WARNING: Does not return */
  pcVar2 = (code *)invalidInstructionException();
  (*pcVar2)();
}

