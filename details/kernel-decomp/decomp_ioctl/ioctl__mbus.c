// ioctl__mbus @ ffffffff8090ebe0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__mbus(undefined8 param_1,long param_2,long *param_3)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  undefined8 uVar4;
  long *plVar5;
  undefined1 auStack_48 [8];
  undefined8 uStack_40;
  int iStack_38;
  long lStack_30;
  
  lStack_30 = __stack_chk_guard;
  uVar4 = FUN_ffffffff806a4c60(auStack_48);
  if ((int)uVar4 != 0) goto LAB_ffffffff8090ec10;
  if (param_2 < 0xc0288c01) {
    if (param_2 != 0xc0108c02) {
      if (param_2 != 0xc0188c04) {
LAB_ffffffff8090ed14:
        printf("**[mbus:%d] EINVAL\n",0x19e);
        uVar4 = 0x16;
        goto LAB_ffffffff8090ec10;
      }
      iVar3 = FUN_ffffffff80b78310(param_3);
LAB_ffffffff8090ed6c:
      uVar4 = 0x16;
      if (iVar3 != 0) goto LAB_ffffffff8090ec10;
LAB_ffffffff8090ed96:
      uVar4 = 0;
      goto LAB_ffffffff8090ec10;
    }
    if (param_3 == (long *)0x0) {
      uVar4 = 0x171;
    }
    else {
      if (((((int)*param_3 == 1) && (*(int *)((long)param_3 + 4) == 0)) && ((int)param_3[1] == 0))
         && (*(int *)((long)param_3 + 0xc) == 0)) {
        mtx_lock_flags(&DAT_ffffffff83b5c480,0,0,0);
        DAT_ffffffff83b5fc18 = 1;
        mtx_unlock_flags(&DAT_ffffffff83b5c480,0,0,0);
        goto LAB_ffffffff8090ed96;
      }
      uVar4 = 0x178;
    }
  }
  else if (param_2 == 0xc1108c03) {
    if (param_3 != (long *)0x0) {
      iVar3 = FUN_ffffffff80b78240(param_3);
      goto LAB_ffffffff8090ed6c;
    }
    uVar4 = 0x187;
  }
  else {
    if (param_2 != 0xc0288c01) goto LAB_ffffffff8090ed14;
    if (param_3 != (long *)0x0) {
      iVar3 = *(int *)((long)param_3 + 0xc);
      lVar1 = *param_3;
      mtx_lock_flags(&DAT_ffffffff83b5c480,0,0,0);
      for (plVar5 = DAT_ffffffff83b5f500; plVar5 != (long *)0x0; plVar5 = (long *)plVar5[5]) {
        if ((*(int *)((long)plVar5 + 0xc) == iVar3) && (*plVar5 == lVar1)) {
          iStack_38 = *(int *)((long)plVar5 + 0x24);
          iVar3 = *(int *)((long)plVar5 + 0x14);
          lVar1 = plVar5[3];
          uStack_40 = *(undefined8 *)((long)plVar5 + 0x1c);
          mtx_unlock_flags(&DAT_ffffffff83b5c480,0,0,0);
          *(int *)((long)param_3 + 0x14) = iVar3;
          *(int *)(param_3 + 3) = (int)lVar1;
          if ((int)lVar1 != 0) {
            *(int *)((long)param_3 + 0x24) = iStack_38;
            *(undefined8 *)((long)param_3 + 0x1c) = uStack_40;
          }
          goto LAB_ffffffff8090ed96;
        }
      }
      mtx_unlock_flags(&DAT_ffffffff83b5c480,0,0,0);
      *(int *)((long)param_3 + 0x14) = -1;
      goto LAB_ffffffff8090ed96;
    }
    uVar4 = 0x14c;
  }
  printf("**[mbus:%d] EPERM\n",uVar4);
  uVar4 = 1;
LAB_ffffffff8090ec10:
  if (__stack_chk_guard != lStack_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar4;
}

