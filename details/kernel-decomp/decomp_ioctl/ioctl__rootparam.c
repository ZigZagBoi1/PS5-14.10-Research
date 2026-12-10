// ioctl__rootparam @ ffffffff80b2e450  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__rootparam(undefined8 param_1,long param_2,undefined8 *param_3)

{
  ulong uVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  void *__ptr;
  ulong uVar6;
  undefined8 *in_GS_OFFSET;
  undefined4 local_44;
  ulong local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (param_2 == 0xc0305203) {
    if (DAT_ffffffff83db8438 == 0) {
      iVar3 = -0x28;
    }
    else {
      iVar3 = FUN_ffffffff80b2e600(0,0,&DAT_ffffffff83db8440,0x800,DAT_ffffffff83db843c,1);
    }
  }
  else {
    if (param_2 == 0xc0305202) {
      local_44 = 1;
      uVar6 = 0x100800;
    }
    else {
      uVar5 = 0xfffffffd;
      if (param_2 != 0xc0305201) goto LAB_ffffffff80b2e5a2;
      uVar6 = 0x8800;
      local_44 = 0;
    }
    __ptr = malloc(0x100800);
    uVar1 = param_3[4];
    local_40 = 0;
    if (uVar6 < uVar1 || uVar1 < 0x801) {
      iVar3 = -0x16;
      iVar4 = -0x16;
      if (__ptr == (void *)0x0) goto LAB_ffffffff80b2e59c;
    }
    else {
      uVar5 = param_3[3];
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar3 = copyin(uVar5,__ptr,uVar1);
      iVar4 = -0xe;
      if ((iVar3 == 0) &&
         (iVar4 = FUN_ffffffff80b2e600(__ptr,&local_40,__ptr,uVar1,local_44,0), iVar4 == 0)) {
        iVar4 = -0x16;
        if ((param_3[1] != 0) && (local_40 <= (ulong)param_3[1])) {
          param_3[2] = local_40;
          iVar3 = FUN_ffffffff80b2e9c0(__ptr,*param_3);
          iVar4 = -0xe;
          if (iVar3 == 0) {
            iVar4 = 0;
          }
        }
      }
    }
    iVar3 = iVar4;
    free(__ptr);
  }
LAB_ffffffff80b2e59c:
  uVar5 = 0;
  *(int *)(param_3 + 5) = iVar3;
LAB_ffffffff80b2e5a2:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar5;
}

