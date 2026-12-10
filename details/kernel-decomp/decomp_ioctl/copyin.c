// copyin @ ffffffff80460eb0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: manual | other evidence: copyin (manual) */

undefined8 copyin(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3)

{
  ulong uVar1;
  undefined8 *extraout_RDX;
  undefined8 *puVar2;
  long *in_GS_OFFSET;
  undefined1 uStack0000000000000008;
  undefined1 auStack_88 [128];
  
  if (!CARRY8((ulong)param_2,(ulong)param_3)) {
    if (((undefined1 *)((long)param_2 + (long)param_3) <= auStack_88 + 0x80) ||
       ((long)&uStack0000000000000008 <= (long)param_2)) goto LAB_ffffffff80460eda;
    param_1 = param_2;
    FUN_ffffffff80460c00();
    param_2 = param_3;
  }
  FUN_ffffffff80460c10();
  param_3 = extraout_RDX;
LAB_ffffffff80460eda:
  *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0xffffffff80460f70;
  if (param_3 != (undefined8 *)0x0) {
    if (((CARRY8((ulong)param_1,(ulong)param_3)) ||
        ((undefined1 *)0x800000000000 < (undefined1 *)((long)param_1 + (long)param_3))) ||
       (*(char *)(*(long *)(*in_GS_OFFSET + 8) + 0x591) != '\0')) {
      *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0;
      return 0xe;
    }
    puVar2 = (undefined8 *)((ulong)param_1 & 0x7fffffffffff);
    for (uVar1 = (ulong)param_3 >> 3; uVar1 != 0; uVar1 = uVar1 - 1) {
      *param_2 = *puVar2;
      puVar2 = puVar2 + 1;
      param_2 = param_2 + 1;
    }
    for (uVar1 = (ulong)param_3 & 7; uVar1 != 0; uVar1 = uVar1 - 1) {
      *(undefined1 *)param_2 = *(undefined1 *)puVar2;
      puVar2 = (undefined8 *)((long)puVar2 + 1);
      param_2 = (undefined8 *)((long)param_2 + 1);
    }
  }
  *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0;
  return 0;
}

