// ioctl__gsched_is @ ffffffff809c3db0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__gsched_is(long param_1,long param_2,ulong *param_3,undefined8 param_4,long param_5)

{
  int *piVar1;
  ulong uVar2;
  code *pcVar3;
  bool bVar4;
  uint uVar5;
  int iVar6;
  ulong uVar7;
  undefined8 uVar8;
  uint uVar9;
  long lVar10;
  uint uVar11;
  uint uVar12;
  undefined8 local_70;
  undefined8 local_68;
  undefined1 local_5c [4];
  long local_58;
  long local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if ((DAT_ffffffff83c6e8c8 != param_1) && (-1 < DAT_ffffffff82763d40)) {
    getmicrouptime(&local_48);
    printf("%ld.%06ld,[%d]%10s(%d): %28s,!! BUG: routing error?\n",local_48,local_40,0,"gsched_is",
           0x6db,"gsched_is_ioctl");
  }
  uVar7 = priv_check(param_5,0x2ab);
  if ((int)uVar7 != 0) goto LAB_ffffffff809c3e35;
  uVar7 = 0xfffffffd;
  if (param_2 < 0xc0209404) {
    if (param_2 == 0x80209406) {
      uVar7 = 0x16;
      if (0 < DAT_ffffffff82763d40) {
        getmicrouptime(&local_48);
        printf("%ld.%06ld,[%d]%10s(%d): %28s,!\tIOSCHEDIOCSETPRIOFD has been deprecated\n",local_48,
               local_40,1,"gsched_is",0x6f0,"gsched_is_ioctl");
        uVar7 = 0x16;
      }
    }
    else if (param_2 == 0xc0209402) {
      uVar7 = 1;
    }
    goto LAB_ffffffff809c3e35;
  }
  if (param_2 == 0xc0209406) {
    uVar2 = *param_3;
    uVar7 = 0x16;
    if ((long)(int)uVar2 != uVar2) goto LAB_ffffffff809c3e35;
    lVar10 = *(long *)(*(long *)(param_5 + 8) + 0x48);
    uVar7 = 9;
    if (lVar10 == 0) goto LAB_ffffffff809c3e35;
    uVar8 = __cap_rights_init(0,&local_48,0);
    iVar6 = fget_unlocked(lVar10,uVar2 & 0xffffffff,uVar8,&local_58,local_5c);
    uVar7 = 9;
    if (iVar6 != 0) goto LAB_ffffffff809c3e35;
    uVar7 = *(ulong *)(local_58 + 0x50);
    if ((uVar7 == 0) && (uVar7 = *(ulong *)(param_5 + 0x4f0), uVar7 == 0)) {
      uVar7 = FUN_ffffffff809c4250
                        (*(undefined8 *)(*(long *)(param_5 + 8) + 0xc88),param_3,&local_50);
      if ((int)uVar7 == -2) goto LAB_ffffffff809c414d;
      if ((int)uVar7 == 0) {
        iVar6 = *(int *)(local_58 + 0x28);
        goto joined_r0xffffffff809c4179;
      }
    }
    else {
      uVar5 = (((uint)uVar7 & 0xff0000) == 0x10000) + 1;
      uVar11 = 0xffffffff;
      if ((uVar7 & 0xffff) < 8) {
        uVar11 = (uint)(uVar7 & 0xffff);
      }
      uVar9 = (uint)param_3[1];
      if (uVar9 == 0xffffffff) {
        *(uint *)(param_3 + 1) = uVar5;
        uVar9 = uVar5;
        uVar12 = *(uint *)((long)param_3 + 0xc);
        if (*(uint *)((long)param_3 + 0xc) == 0xffffffff) {
          *(uint *)((long)param_3 + 0xc) = uVar11;
          goto LAB_ffffffff809c414d;
        }
      }
      else {
        uVar12 = *(uint *)((long)param_3 + 0xc);
        if (*(uint *)((long)param_3 + 0xc) == 0xffffffff) {
          uVar12 = uVar11;
        }
      }
      local_50 = 0;
      if (-1 < (int)(uVar9 | uVar12)) {
        local_50 = (ulong)uVar12 + 0x10000 + (ulong)(uVar9 != 2) * 0x20000;
      }
      *(uint *)(param_3 + 1) = uVar5;
      *(uint *)((long)param_3 + 0xc) = uVar11;
      iVar6 = *(int *)(local_58 + 0x28);
joined_r0xffffffff809c4179:
      if (iVar6 == 0) {
        uVar7 = 0x10;
        if (-1 < DAT_ffffffff82763d40) {
          getmicrouptime(&local_70);
          printf("%ld.%06ld,[%d]%10s(%d): %28s,!! BUG: close/setprio race on file?\n",local_70,
                 local_68,0,"gsched_is",0x652,"set_prio_file");
          uVar7 = 0x10;
        }
      }
      else {
        *(long *)(local_58 + 0x50) = local_50;
LAB_ffffffff809c414d:
        uVar7 = 0;
      }
    }
    LOCK();
    piVar1 = (int *)(local_58 + 0x28);
    iVar6 = *piVar1;
    *piVar1 = *piVar1 + -1;
    UNLOCK();
    if (iVar6 == 1) {
      uVar7 = uVar7 & 0xffffffff;
      _fdrop(local_58,param_5);
    }
    goto LAB_ffffffff809c3e35;
  }
  if (param_2 != 0xc0209404) goto LAB_ffffffff809c3e35;
  uVar2 = *param_3;
  bVar4 = true;
  if ((uVar2 != 0) && (uVar2 != (long)*(int *)(param_5 + 0x9c))) {
    uVar7 = 0x16;
    if ((long)(int)uVar2 != uVar2) goto LAB_ffffffff809c3e35;
    param_5 = tdfind(uVar2,0xffffffff);
    uVar7 = 0x16;
    if (param_5 == 0) goto LAB_ffffffff809c3e35;
    bVar4 = false;
  }
  uVar7 = *(ulong *)(param_5 + 0x4f0);
  if (uVar7 == 0) {
    if (*(long *)(param_5 + 8) != 0) {
      uVar7 = *(ulong *)(*(long *)(param_5 + 8) + 0xc88);
      uVar5 = (((uint)uVar7 & 0xff0000) == 0x10000) + 1;
      uVar11 = 0xffffffff;
      if ((uVar7 & 0xffff) < 8) {
        uVar11 = (uint)(uVar7 & 0xffff);
      }
      uVar9 = 4;
      if (uVar7 != 0) {
        uVar9 = uVar11;
      }
      goto LAB_ffffffff809c406b;
    }
    uVar7 = 0x16;
  }
  else {
    uVar5 = (((uint)uVar7 & 0xff0000) == 0x10000) + 1;
    uVar9 = 0xffffffff;
    if ((uVar7 & 0xffff) < 8) {
      uVar9 = (uint)(uVar7 & 0xffff);
    }
LAB_ffffffff809c406b:
    uVar11 = (uint)param_3[1];
    if (uVar11 == 0xffffffff) {
      *(uint *)(param_3 + 1) = uVar5;
      uVar11 = uVar5;
      uVar12 = *(uint *)((long)param_3 + 0xc);
      if (*(uint *)((long)param_3 + 0xc) != 0xffffffff) goto LAB_ffffffff809c4092;
      *(uint *)((long)param_3 + 0xc) = uVar9;
    }
    else {
      uVar12 = *(uint *)((long)param_3 + 0xc);
      if (*(uint *)((long)param_3 + 0xc) == 0xffffffff) {
        uVar12 = uVar9;
      }
LAB_ffffffff809c4092:
      *(uint *)(param_3 + 1) = uVar5;
      *(uint *)((long)param_3 + 0xc) = uVar9;
      lVar10 = 0;
      if (-1 < (int)(uVar11 | uVar12)) {
        lVar10 = (ulong)uVar12 + 0x10000 + (ulong)(uVar11 != 2) * 0x20000;
      }
      *(long *)(param_5 + 0x4f0) = lVar10;
    }
    uVar7 = 0;
  }
  if (!bVar4) {
    mtx_unlock_flags(*(long *)(param_5 + 8) + 0x148,0,0,0);
  }
LAB_ffffffff809c3e35:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar7;
}

