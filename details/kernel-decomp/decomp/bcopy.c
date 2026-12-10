// bcopy @ ffffffff80461810  (PS5 kernel 14.22, Ghidra decompilation)


void bcopy(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3)

{
  ulong uVar1;
  undefined8 *extraout_RDX;
  undefined8 *puVar2;
  undefined8 *puVar3;
  undefined1 uStack0000000000000008;
  undefined1 auStack_88 [128];
  
  if (!CARRY8((ulong)param_2,(ulong)param_3)) {
    if (((undefined1 *)((long)param_2 + (long)param_3) <= auStack_88 + 0x80) ||
       ((long)&uStack0000000000000008 <= (long)param_2)) goto LAB_ffffffff8046183a;
    param_1 = param_2;
    func_0xffffffff80460c00();
    param_2 = param_3;
  }
  func_0xffffffff80460c10();
  param_3 = extraout_RDX;
LAB_ffffffff8046183a:
  if ((undefined8 *)((long)param_2 - (long)param_1) < param_3) {
    uVar1 = (ulong)param_3 & 7;
    puVar2 = (undefined8 *)((long)param_1 + (long)param_3);
    puVar3 = (undefined8 *)((long)param_2 + (long)param_3);
    while( true ) {
      if (uVar1 == 0) break;
      uVar1 = uVar1 - 1;
      *(undefined1 *)((long)puVar3 + -1) = *(undefined1 *)((long)puVar2 + -1);
      puVar2 = (undefined8 *)((long)puVar2 + -1);
      puVar3 = (undefined8 *)((long)puVar3 + -1);
    }
    uVar1 = (ulong)param_3 >> 3;
    while( true ) {
      puVar3 = puVar3 + -1;
      puVar2 = puVar2 + -1;
      if (uVar1 == 0) break;
      uVar1 = uVar1 - 1;
      *puVar3 = *puVar2;
    }
    return;
  }
  for (uVar1 = (ulong)param_3 >> 3; uVar1 != 0; uVar1 = uVar1 - 1) {
    *param_2 = *param_1;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  }
  for (uVar1 = (ulong)param_3 & 7; uVar1 != 0; uVar1 = uVar1 - 1) {
    *(undefined1 *)param_2 = *(undefined1 *)param_1;
    param_1 = (undefined8 *)((long)param_1 + 1);
    param_2 = (undefined8 *)((long)param_2 + 1);
  }
  return;
}

