// ipmicmd_809efd10 @ ffffffff809efd10  (PS5 kernel 14.22, Ghidra decompilation)


int ipmicmd_809efd10(ulong param_1,ulong *param_2,undefined4 *param_3)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  bool bVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  ulong uVar9;
  long *in_GS_OFFSET;
  undefined8 local_78;
  undefined4 local_64;
  long local_60;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  iVar7 = -0x7c4a3cf0;
  local_38 = __stack_chk_guard;
  local_60 = 0;
  local_58 = 0;
  iVar6 = ipmi_acquire_kid(param_1,0x8002,&local_60,0x3ffffff);
  if (iVar6 == 0) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 0x18),0x20);
    iVar6 = 0;
    FUN_ffffffff80e78f30(*(undefined8 *)(local_60 + 0x28),0,0,0);
    lVar2 = *(long *)(local_60 + 0x28);
    uVar9 = (ulong)*(uint *)(lVar2 + 0x20);
    if ((*(uint *)(lVar2 + 0x20) & 0x20000) == 0) {
      uVar8 = 0x4640002;
      iVar6 = 3;
      bVar4 = false;
    }
    else {
      iVar7 = *(int *)(lVar2 + 0x194);
      if (iVar7 == -1) {
        uVar8 = 0x4640001;
        iVar7 = -1;
        iVar6 = 3;
        uVar9 = 0;
        bVar4 = false;
      }
      else {
        uVar8 = 0x4640000;
        bVar4 = true;
        uVar9 = 0;
      }
    }
    local_78 = 0;
    FUN_ffffffff80e798b0(lVar2,0,0);
    FUN_ffffffff80817330(param_1 & 0xffffffff,0x8002,0);
    bVar5 = true;
    if (bVar4) {
      local_64 = 0;
      FUN_ffffffff80e78770(&allproc_lock,0,0,0);
      for (lVar2 = *(long *)(DAT_ffffffff837c9e38 + ((long)iVar7 & DAT_ffffffff837c9e30) * 8);
          lVar2 != 0; lVar2 = *(long *)(lVar2 + 0xc0)) {
        if (*(int *)(lVar2 + 0xbc) == iVar7) {
          lVar1 = lVar2 + 0x148;
          mtx_lock_flags(lVar1,0,0,0);
          if (*(int *)(lVar2 + 0xb8) != 0) {
            local_64 = FUN_ffffffff80811680(*(undefined8 *)(lVar2 + 0x40));
            iVar7 = 0;
            mtx_unlock_flags(lVar1,0,0,0);
            FUN_ffffffff80e79700(&allproc_lock,0,0);
            uVar9 = *param_2;
            FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
            iVar6 = copyout(&local_64,uVar9,4);
            if (iVar6 == 0) {
              *param_3 = 0;
              goto LAB_ffffffff809f00bc;
            }
            uVar9 = *param_2;
            bVar5 = false;
            local_78 = 0xa0020320;
            uVar8 = uVar8 | 4;
            goto LAB_ffffffff809eff8c;
          }
          mtx_unlock_flags(lVar1,0,0,0);
          break;
        }
      }
      local_78 = 0;
      FUN_ffffffff80e79700(&allproc_lock,0,0);
      uVar8 = 0x4640003;
      iVar6 = 3;
      uVar9 = 0;
    }
  }
  else {
    uVar8 = 0x4640000;
    bVar5 = false;
    uVar9 = 0;
    local_78 = 0xa0020320;
  }
LAB_ffffffff809eff8c:
  FUN_ffffffff80e2b5f0
            (*in_GS_OFFSET,0x4716,0xffffffff,0xffffffff,param_1 & 0xffffffff,iVar6 + -0x7ffe0000,
             uVar8,uVar9,&local_58);
  iVar7 = FUN_ffffffff80d2f940();
  pcVar3 = DAT_ffffffff83e369a0;
  if ((iVar7 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff8277e3c0,DAT_ffffffff83e369a0);
    }
    (*pcVar3)(8,2,0x4716,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              (param_1 & 0xffff) << 0x20 | 0xffffffff,CONCAT44(uVar8,iVar6 + -0x7ffe0000),uVar9);
  }
  iVar7 = iVar6;
  if ((!bVar5) && (lVar2 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar2 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar2 + 0x9c),lVar2 + 0x294,local_78,uVar8,uVar9);
    FUN_ffffffff80eccfe0(lVar2,local_78);
  }
LAB_ffffffff809f00bc:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return iVar7;
}

