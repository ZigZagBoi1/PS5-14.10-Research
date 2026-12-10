// ioctl__gic @ ffffffff80cdfc10  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__gic(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  undefined8 uVar1;
  undefined8 uVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  undefined8 *in_GS_OFFSET;
  undefined2 local_4a8 [2];
  undefined1 local_4a4 [1132];
  long local_38;
  
  uVar6 = 0xfffffffd;
  local_38 = __stack_chk_guard;
  uVar1 = *(undefined8 *)(*(long *)(param_5 + 0x140) + 0x58);
  if (param_2 == 0xc0104701) {
    bzero(local_4a8,0x470);
    uVar2 = *param_3;
    uVar6 = 0;
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar4 = copyin(uVar2,local_4a8,0x470);
    iVar5 = -0x7e97ff01;
    if (iVar4 == 0) {
      local_4a8[0] = 1;
      memcpy(local_4a4,*(long *)(param_5 + 8) + 0x470,10);
      iVar5 = sceSblDiscidGetGicData
                        ((ulong)((uint)((ulong)uVar1 >> 0x3c) == 4) << 0x10,
                         *(undefined4 *)(param_3 + 1),local_4a8);
      if (iVar5 == 0) {
        uVar1 = *param_3;
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar4 = copyout(local_4a8,uVar1,0x470);
        iVar5 = -0x7e97ff01;
        if (iVar4 == 0) {
          iVar5 = 0;
        }
      }
    }
    *(int *)((long)param_3 + 0xc) = iVar5;
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar6;
}

