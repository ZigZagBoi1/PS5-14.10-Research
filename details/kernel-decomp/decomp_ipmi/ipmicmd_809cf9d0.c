// ipmicmd_809cf9d0 @ ffffffff809cf9d0  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809cf9d0(long param_1,int param_2,uint *param_3,undefined4 *param_4)

{
  long lVar1;
  ulong uVar2;
  code *pcVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  long lVar9;
  undefined4 uVar10;
  uint uVar11;
  long *in_GS_OFFSET;
  long local_88;
  ulong local_80;
  ulong local_68;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_68 = 0;
  local_58 = 0;
  local_88 = 0xa002031f;
  if ((param_3[4] & 3) - 1 < 2) {
    if ((~param_3[4] & 0x30) == 0) {
      uVar11 = 0x4910001;
      goto LAB_ffffffff809cfa7f;
    }
    iVar6 = ipmi_acquire_kid(param_2,0x8004,&local_60,0x3ffffff);
    if (iVar6 == 0) {
      FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
      FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
      lVar1 = *(long *)(local_60 + 0x28);
      if (*(long *)(lVar1 + 0x460) == 0) {
        uVar10 = 0xffffffff;
      }
      else {
        uVar10 = *(undefined4 *)(*(long *)(lVar1 + 0x460) + 8);
      }
      uVar7 = *(uint *)(lVar1 + 0x20);
      uVar8 = *(uint *)(lVar1 + 0x38);
      if ((uVar7 & 0xffff0004) == 0x4020004) {
        uVar7 = *param_3;
        if (uVar7 < *(uint *)(lVar1 + 400)) {
          lVar9 = (ulong)uVar7 * 0x20;
          if (((*(byte *)(lVar1 + 0x1d4 + lVar9) & 0x10) == 0) ||
             (uVar7 = *(uint *)(lVar1 + lVar9 + 0x1d0), uVar7 == 0)) {
            local_68 = *(ulong *)(lVar1 + 0x1c8 + lVar9);
            uVar2 = *(ulong *)(param_3 + 2);
            uVar11 = param_3[4];
            if ((uVar11 & 1) == 0) {
              if ((uVar2 & local_68) == 0) goto LAB_ffffffff809cfd6e;
            }
            else if ((uVar2 & local_68) != uVar2) {
LAB_ffffffff809cfd6e:
              bVar4 = true;
              local_88 = 0;
              iVar6 = 0x10;
              uVar11 = 0x4910000;
              uVar7 = 0;
              goto LAB_ffffffff809cfdb2;
            }
            if ((uVar11 & 0x10) == 0) {
              if ((uVar11 & 0x20) != 0) {
                *(ulong *)(lVar1 + lVar9 + 0x1c8) = ~uVar2 & local_68;
              }
            }
            else {
              *(undefined8 *)(lVar1 + lVar9 + 0x1c8) = 0;
            }
            uVar11 = 0x4910000;
            bVar4 = true;
            uVar7 = 0;
            local_88 = 0;
            iVar6 = 0;
            goto LAB_ffffffff809cfdb2;
          }
          iVar6 = 1;
          uVar11 = 0x4910005;
        }
        else {
          iVar6 = 0x16;
          uVar11 = 0x4910004;
        }
        bVar4 = false;
        local_88 = 0xa002031f;
      }
      else {
        local_88 = 0;
        bVar4 = false;
        iVar6 = 3;
        uVar11 = 0x4910003;
      }
LAB_ffffffff809cfdb2:
      local_80 = (ulong)uVar7;
      FUN_ffffffff80e798b0(*(undefined8 *)(local_60 + 0x28),0,0);
      FUN_ffffffff80817330(param_2,0x8004,0);
      if ((bVar4) && (lVar1 = *(long *)(param_3 + 6), lVar1 != 0)) {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar5 = copyout(&local_68,lVar1,8);
        if (iVar5 != 0) {
          local_80 = *(ulong *)(param_3 + 6);
          local_88 = 0xa002031f;
          uVar11 = uVar11 | 6;
          iVar6 = iVar5;
        }
      }
    }
    else {
      uVar10 = 0xffffffff;
      uVar11 = 0x4910002;
      local_80 = 0;
      uVar8 = 0xffffffff;
      local_88 = 0xa002031f;
    }
    if (iVar6 == 0x10) goto LAB_ffffffff809cfb71;
    if (iVar6 == 0) {
      iVar6 = 0;
      *param_4 = 0;
      goto LAB_ffffffff809cfb71;
    }
  }
  else {
    printf("[IPMIMGR](%d):ERROR: ",0x253);
    printf("[0x%08x] syscallPollEventFlag(0x%08x), waitMode=0x%08x\n",
           *(undefined4 *)(param_1 + 0x9c),param_2,param_3[4]);
    uVar11 = 0x4910000;
LAB_ffffffff809cfa7f:
    iVar6 = 0x16;
    local_80 = 0;
    uVar8 = 0xffffffff;
    uVar10 = 0xffffffff;
  }
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x2717,uVar8,param_2,uVar10,iVar6 + -0x7ffe0000,uVar11,local_80,&local_58
            );
  iVar5 = FUN_ffffffff80d2f940();
  pcVar3 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82764880,DAT_ffffffff83e369a0);
    }
    (*pcVar3)(8,2,0x2717,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              CONCAT44(uVar10,uVar8 & 0xffff | param_2 << 0x10) & 0xffffffffffff,
              CONCAT44(uVar11,iVar6 + -0x7ffe0000),local_80);
  }
LAB_ffffffff809cfb71:
  if ((local_88 != 0) &&
     (lVar1 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar1 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar1 + 0x9c),lVar1 + 0x294,local_88,uVar11,local_80);
    FUN_ffffffff80eccfe0(lVar1,local_88);
  }
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return iVar6;
}

