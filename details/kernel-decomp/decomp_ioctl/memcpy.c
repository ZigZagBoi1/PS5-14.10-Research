// memcpy @ ffffffff80460ce0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (strong) */

undefined8 * memcpy(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3)

{
  ulong uVar1;
  undefined8 *extraout_RDX;
  undefined8 *puVar2;
  undefined1 uStack0000000000000008;
  undefined1 auStack_88 [128];
  
  if (!CARRY8((ulong)param_1,(ulong)param_3)) {
    if (((undefined1 *)((long)param_1 + (long)param_3) <= auStack_88 + 0x80) ||
       ((long)&uStack0000000000000008 <= (long)param_1)) goto LAB_ffffffff80460d0a;
    FUN_ffffffff80460c00();
    param_2 = param_3;
  }
  FUN_ffffffff80460c10();
  param_3 = extraout_RDX;
LAB_ffffffff80460d0a:
  puVar2 = param_1;
  for (uVar1 = (ulong)param_3 >> 3; uVar1 != 0; uVar1 = uVar1 - 1) {
    *puVar2 = *param_2;
    param_2 = param_2 + 1;
    puVar2 = puVar2 + 1;
  }
  for (uVar1 = (ulong)param_3 & 7; uVar1 != 0; uVar1 = uVar1 - 1) {
    *(undefined1 *)puVar2 = *(undefined1 *)param_2;
    param_2 = (undefined8 *)((long)param_2 + 1);
    puVar2 = (undefined8 *)((long)puVar2 + 1);
  }
  return param_1;
}

