// cpu_fetch_syscall_args @ ffffffff805f8320  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 cpu_fetch_syscall_args(long param_1,uint *param_2)

{
  uint *puVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  undefined8 uVar5;
  long lVar6;
  uint *puVar7;
  uint uVar8;
  uint uVar9;
  undefined8 *in_GS_OFFSET;
  
  puVar1 = *(uint **)(param_1 + 0x460);
  lVar2 = *(long *)(param_1 + 8);
  lVar3 = *(long *)(puVar1 + 0x40);
  uVar8 = puVar1[0xc];
  *param_2 = uVar8;
  if ((uVar8 == 0xc6) || (uVar8 == 0)) {
    uVar8 = *puVar1;
    uVar9 = 5;
    lVar6 = 1;
    *param_2 = uVar8;
  }
  else {
    uVar9 = 6;
    lVar6 = 0;
  }
  puVar7 = *(uint **)(lVar2 + 0xa08);
  if (puVar7[4] != 0) {
    uVar8 = puVar7[4] & uVar8;
    *param_2 = uVar8;
    puVar7 = *(uint **)(lVar2 + 0xa08);
  }
  lVar2 = *(long *)(puVar7 + 2);
  uVar4 = (ulong)uVar8;
  if (*puVar7 <= uVar8) {
    uVar4 = 0;
  }
  *(ulong *)(param_2 + 2) = lVar2 + uVar4 * 0x30;
  param_2[0x14] = *(uint *)(lVar2 + uVar4 * 0x30);
  bcopy(puVar1 + lVar6 * 2,param_2 + 4,(ulong)(uVar9 * 8));
  uVar8 = param_2[0x14] - uVar9;
  if (uVar8 != 0 && (int)uVar9 <= (int)param_2[0x14]) {
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    uVar5 = copyin_460eb0(lVar3 + 8,param_2 + 4 + (ulong)uVar9 * 2,(ulong)uVar8 << 3);
    if ((int)uVar5 != 0) {
      return uVar5;
    }
  }
  *(undefined8 *)(param_1 + 0x408) = 0;
  *(undefined8 *)(param_1 + 0x410) = *(undefined8 *)(puVar1 + 4);
  return 0;
}

