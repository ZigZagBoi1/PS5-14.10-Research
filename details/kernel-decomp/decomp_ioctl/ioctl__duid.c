// ioctl__duid @ ffffffff8076fe50  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg | other evidence: duid_ioctl (cdevsw) */

undefined8
ioctl__duid(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  undefined4 uVar5;
  uint uVar6;
  undefined8 *in_GS_OFFSET;
  undefined2 local_128;
  undefined5 uStack_126;
  undefined4 uStack_121;
  undefined1 local_118 [64];
  undefined7 local_d8;
  undefined4 uStack_d1;
  undefined2 local_c8 [8];
  undefined1 local_b8 [64];
  undefined1 local_78 [64];
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar4 = 1;
  if ((*(byte *)(*(long *)(param_5 + 8) + 0x468) & 8) != 0) {
    uVar6 = (uint)((uint)((ulong)*(undefined8 *)(*(long *)(param_5 + 0x140) + 0x58) >> 0x3c) == 4)
            << 0x10;
    if (param_2 == 0xc0104402) {
      bzero(local_c8,0x90);
      local_c8[0] = 2;
      local_128 = 0;
      uStack_126 = 0;
      uStack_121 = 0;
      memcpy(local_b8,*(long *)(param_5 + 8) + 0x470,10);
      iVar2 = sceSblDiscidGetId2(*(undefined4 *)(param_3 + 1),&local_128,uVar6,local_c8);
      if (iVar2 == 0) {
        uVar4 = *param_3;
        iVar2 = 0;
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar3 = copyout(local_c8,uVar4,0x90);
        if (iVar3 != 0) {
          printf("INFO1: %s(%d) copyout error\n","discid_ioctl",0xe1);
          iVar2 = -0x7e97ff01;
        }
      }
      uVar4 = 0;
      *(int *)((long)param_3 + 0xc) = iVar2;
    }
    else {
      uVar4 = 0xfffffffd;
      if (param_2 == 0xc0104401) {
        bzero(local_c8,0x90);
        local_c8[0] = 2;
        local_d8 = 0;
        uStack_d1 = 0;
        memcpy(local_b8,*(long *)(param_5 + 8) + 0x470,10);
        iVar2 = sceSblDiscidGetId2(0,&local_d8,uVar6 | 0x100,local_c8);
        bzero(&local_128,0x50);
        local_128 = 1;
        memcpy(local_118,local_78,0x20);
        uVar4 = *param_3;
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar3 = copyout(&local_128,uVar4,0x50);
        uVar4 = 0;
        uVar5 = 0x816800ff;
        if (iVar3 == 0 && iVar2 == 0) {
          uVar5 = 0;
        }
        *(undefined4 *)(param_3 + 1) = uVar5;
      }
    }
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar4;
}

