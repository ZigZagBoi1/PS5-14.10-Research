// ipmicmd_80d6e2d0 @ ffffffff80d6e2d0  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_80d6e2d0(undefined8 param_1,ulong param_2,undefined4 *param_3,undefined8 param_4)

{
  long lVar1;
  code *pcVar2;
  uint uVar3;
  ulong uVar4;
  undefined1 *puVar5;
  undefined8 *in_GS_OFFSET;
  undefined1 local_3c [4];
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar1 = *(long *)(param_3 + 8);
  if (lVar1 == 0) {
    puVar5 = (undefined1 *)0x0;
  }
  else {
    param_2 = param_2 & 0xffffffff;
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
    puVar5 = local_3c;
    uVar4 = copyin(lVar1,puVar5,4);
    if ((int)uVar4 != 0) goto LAB_ffffffff80d6e3a2;
  }
  uVar4 = FUN_ffffffff80d6e3d0
                    (param_1,param_2,*param_3,*(undefined8 *)(param_3 + 2),
                     *(undefined8 *)(param_3 + 4),*(undefined8 *)(param_3 + 6),puVar5,param_4,0x456)
  ;
  lVar1 = *(long *)(param_3 + 8);
  if (lVar1 != 0) {
    FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar3 = copyout(local_3c,lVar1,4);
    uVar4 = uVar4 & 0xffffffff;
    if (uVar3 != 0) {
      uVar4 = (ulong)uVar3;
    }
  }
LAB_ffffffff80d6e3a2:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar4;
}

