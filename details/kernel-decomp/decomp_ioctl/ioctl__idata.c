// ioctl__idata @ ffffffff809210c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__idata(undefined8 param_1,long param_2,long *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  char *pcVar5;
  long lVar6;
  undefined8 local_16a0;
  undefined1 local_1698 [5736];
  long local_30;
  
  local_30 = __stack_chk_guard;
  iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  uVar4 = 1;
  if (iVar2 == 0) goto LAB_ffffffff80921223;
  if (param_2 == 0xc0205365) {
    iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
    uVar4 = 1;
    if (iVar2 == 0) goto LAB_ffffffff80921223;
    if ((*param_3 != 0) && (0xcf < (ulong)param_3[1])) {
      FUN_ffffffff806a4090(local_1698,0,0xd0);
      local_16a0 = 0xffffffffffffffff;
      iVar2 = FUN_ffffffff8090f370(&local_16a0);
      if (iVar2 == 0) {
        iVar2 = _sceSblIdataSmGetDpData(local_16a0,local_1698,2);
        iVar3 = _sceSblIdataSmExit(local_16a0);
        if (iVar3 != 0) {
          printf("ERROR: %s(%d) smexit:%d\n","sceSblIdataGetCprm",0x67,iVar3);
        }
        if (iVar2 == 0) {
          lVar6 = *param_3;
          uVar4 = 0xd0;
LAB_ffffffff809212fd:
          iVar3 = FUN_ffffffff80921320(local_1698,lVar6,uVar4);
          iVar2 = -0x7ff0f7f4;
          if (iVar3 == 0) {
            iVar2 = 0;
          }
        }
      }
      else {
        pcVar5 = "sceSblIdataGetCprm";
        uVar4 = 0x5f;
LAB_ffffffff80921213:
        printf("ERROR: %s(%d) smsrart:%d\n",pcVar5,uVar4,iVar2);
      }
      goto LAB_ffffffff8092121d;
    }
LAB_ffffffff809211c2:
    *(undefined4 *)(param_3 + 3) = 0x800f0816;
  }
  else {
    uVar4 = 0xfffffffd;
    if (param_2 != 0xc0205364) goto LAB_ffffffff80921223;
    iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
    uVar4 = 1;
    if (iVar2 == 0) goto LAB_ffffffff80921223;
    if ((*param_3 == 0) || ((ulong)param_3[1] < 0x1660)) goto LAB_ffffffff809211c2;
    FUN_ffffffff806a4090(local_1698,0,0x1660);
    local_16a0 = 0xffffffffffffffff;
    iVar2 = FUN_ffffffff8090f370(&local_16a0);
    if (iVar2 != 0) {
      pcVar5 = "sceSblIdataGetAacs";
      uVar4 = 0x4c;
      goto LAB_ffffffff80921213;
    }
    iVar2 = _sceSblIdataSmGetDpData(local_16a0,local_1698,1);
    iVar3 = _sceSblIdataSmExit(local_16a0);
    if (iVar3 != 0) {
      printf("ERROR: %s(%d) smexit:%d\n","sceSblIdataGetAacs",0x54,iVar3);
    }
    if (iVar2 == 0) {
      lVar6 = *param_3;
      uVar4 = 0x1660;
      goto LAB_ffffffff809212fd;
    }
LAB_ffffffff8092121d:
    *(int *)(param_3 + 3) = iVar2;
  }
  uVar4 = 0;
LAB_ffffffff80921223:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar4;
}

