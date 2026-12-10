// sooptcopyin @ ffffffff807140b0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
sooptcopyin(long param_1,undefined8 *param_2,undefined8 *param_3,undefined8 *param_4,
           undefined8 param_5,undefined8 param_6,undefined1 param_7)

{
  ulong uVar1;
  undefined8 *extraout_RDX;
  undefined8 *puVar2;
  undefined8 *puVar3;
  long *in_GS_OFFSET;
  undefined1 auStack_a0 [128];
  
  puVar2 = *(undefined8 **)(param_1 + 0x18);
  if (puVar2 < param_4) {
    return 0x16;
  }
  if (param_3 < puVar2) {
    *(undefined8 **)(param_1 + 0x18) = param_3;
    puVar2 = param_3;
  }
  puVar3 = *(undefined8 **)(param_1 + 0x10);
  if (*(long *)(param_1 + 0x20) == 0) {
    bcopy(puVar3,param_2,puVar2);
    return 0;
  }
  func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff815cf09b,0);
  if (!CARRY8((ulong)param_2,(ulong)puVar2)) {
    if (((undefined1 *)((long)param_2 + (long)puVar2) <= auStack_a0 + 0x98) ||
       ((long)&param_7 <= (long)param_2)) goto LAB_ffffffff80460eda;
    puVar3 = param_2;
    func_0xffffffff80460c00();
    param_2 = puVar2;
  }
  func_0xffffffff80460c10();
  puVar2 = extraout_RDX;
LAB_ffffffff80460eda:
  *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0xffffffff80460f70;
  if (puVar2 != (undefined8 *)0x0) {
    if (((CARRY8((ulong)puVar3,(ulong)puVar2)) ||
        ((undefined1 *)0x800000000000 < (undefined1 *)((long)puVar3 + (long)puVar2))) ||
       (*(char *)(*(long *)(*in_GS_OFFSET + 8) + 0x591) != '\0')) {
      *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0;
      return 0xe;
    }
    puVar3 = (undefined8 *)((ulong)puVar3 & 0x7fffffffffff);
    for (uVar1 = (ulong)puVar2 >> 3; uVar1 != 0; uVar1 = uVar1 - 1) {
      *param_2 = *puVar3;
      puVar3 = puVar3 + 1;
      param_2 = param_2 + 1;
    }
    for (uVar1 = (ulong)puVar2 & 7; uVar1 != 0; uVar1 = uVar1 - 1) {
      *(undefined1 *)param_2 = *(undefined1 *)puVar3;
      puVar3 = (undefined8 *)((long)puVar3 + 1);
      param_2 = (undefined8 *)((long)param_2 + 1);
    }
  }
  *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0;
  return 0;
}

