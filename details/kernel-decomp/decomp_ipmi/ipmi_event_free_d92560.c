// ipmi_event_free_d92560 @ ffffffff80d92560  (PS5 kernel 14.22, Ghidra decompilation)


int ipmi_event_free_d92560
              (undefined8 param_1,uint param_2,int *param_3,undefined4 *param_4,undefined8 param_5)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  long *in_GS_OFFSET;
  undefined4 local_5c;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  uVar5 = (ulong)param_2;
  local_38 = __stack_chk_guard;
  local_58 = 0;
  iVar2 = *param_3;
  lVar6 = (long)iVar2;
  if (lVar6 == 1) {
    iVar2 = 1;
    if ((*(long *)(param_3 + 2) == 0) && (*(long *)(param_3 + 4) == 0)) {
      lVar4 = uma_zalloc(DAT_ffffffff83f66188,0,2,param_4,param_5,1);
      LOCK();
      UNLOCK();
      iVar2 = DAT_ffffffff83f66190 + 1;
      *(int *)(lVar4 + 0x14) = DAT_ffffffff83f66190;
      DAT_ffffffff83f66190 = iVar2;
      *(int *)(lVar4 + 0x10) = *param_3;
      iVar3 = FUN_ffffffff80d922b0(uVar5,lVar4,0x3ffffff);
      if (iVar3 == 0) {
        *param_4 = 0;
        iVar3 = 0;
        goto LAB_ffffffff80d926d1;
      }
      lVar6 = 0;
      uma_zfree(DAT_ffffffff83f66188,lVar4,0);
      iVar2 = *param_3;
      local_5c = 0x2020002;
    }
    else {
      iVar3 = 0x16;
      local_5c = 0x2020001;
      lVar6 = 0;
    }
  }
  else {
    iVar3 = 0x16;
    local_5c = 0x2020000;
  }
  FUN_ffffffff80e2b5f0(param_1,0x1717,uVar5,0xffffffff,0xffffffff,iVar2,0,0,&local_58);
  iVar2 = FUN_ffffffff80d2f940();
  pcVar1 = DAT_ffffffff83e369a0;
  if ((iVar2 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82b162e0,DAT_ffffffff83e369a0);
    }
    (*pcVar1)(8,2,0x1717,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              uVar5 | 0xffffffff0000,*param_3,0);
  }
  lVar4 = *in_GS_OFFSET;
  if (0x34fffff < *(uint *)(*(long *)(lVar4 + 8) + 0x5d4)) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar4 + 0x9c),lVar4 + 0x294,0xa0020320,local_5c,lVar6);
    FUN_ffffffff80eccfe0(lVar4,0xa0020320);
  }
LAB_ffffffff80d926d1:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar3;
}

