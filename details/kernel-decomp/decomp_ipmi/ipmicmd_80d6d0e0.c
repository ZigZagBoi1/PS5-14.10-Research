// ipmicmd_80d6d0e0 @ ffffffff80d6d0e0  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_80d6d0e0(undefined8 param_1,ulong param_2,undefined4 *param_3,undefined8 param_4)

{
  long lVar1;
  code *pcVar2;
  uint uVar3;
  ulong uVar4;
  int *piVar5;
  uint uVar6;
  undefined8 *in_GS_OFFSET;
  int local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar1 = *(long *)(param_3 + 8);
  if (lVar1 == 0) {
    piVar5 = (int *)0x0;
  }
  else {
    param_2 = param_2 & 0xffffffff;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
    piVar5 = &local_3c;
    uVar4 = copyin(lVar1,piVar5,4);
    if ((int)uVar4 != 0) goto LAB_ffffffff80d6d1c0;
  }
  uVar4 = FUN_ffffffff80d6d1f0
                    (param_1,param_2,*param_3,*(undefined8 *)(param_3 + 2),
                     *(undefined8 *)(param_3 + 4),*(undefined8 *)(param_3 + 6),piVar5,param_4,0x251)
  ;
  lVar1 = *(long *)(param_3 + 8);
  if (lVar1 != 0) {
    uVar6 = 0x23;
    if ((uint)uVar4 != 4 || local_3c != 0) {
      uVar6 = (uint)uVar4;
    }
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar3 = copyout(&local_3c,lVar1,4);
    if (uVar3 != 0) {
      uVar6 = uVar3;
    }
    uVar4 = (ulong)uVar6;
  }
LAB_ffffffff80d6d1c0:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar4;
}

