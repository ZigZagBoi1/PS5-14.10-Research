// bzero @ ffffffff80460c20  (PS5 kernel 14.22, Ghidra decompilation)


void bzero(undefined8 *param_1,ulong param_2)

{
  ulong uVar1;
  undefined1 uStack0000000000000008;
  undefined1 auStack_88 [128];
  
  if (!CARRY8((ulong)param_1,param_2)) {
    if (((undefined1 *)((long)param_1 + param_2) <= auStack_88 + 0x80) ||
       ((long)&uStack0000000000000008 <= (long)param_1)) goto LAB_ffffffff80460c4a;
    func_0xffffffff80460c00();
  }
  func_0xffffffff80460c10();
LAB_ffffffff80460c4a:
  for (uVar1 = param_2 >> 3; uVar1 != 0; uVar1 = uVar1 - 1) {
    *param_1 = 0;
    param_1 = param_1 + 1;
  }
  for (param_2 = param_2 & 7; param_2 != 0; param_2 = param_2 - 1) {
    *(undefined1 *)param_1 = 0;
    param_1 = (undefined8 *)((long)param_1 + 1);
  }
  return;
}

