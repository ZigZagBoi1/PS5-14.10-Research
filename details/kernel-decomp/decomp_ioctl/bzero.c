// bzero @ ffffffff80460c20  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: manual */

void bzero(void *__s,size_t __n)

{
  ulong uVar1;
  undefined1 uStack0000000000000008;
  undefined1 auStack_88 [128];
  
  if (!CARRY8((ulong)__s,__n)) {
    if (((undefined1 *)((long)__s + __n) <= auStack_88 + 0x80) ||
       ((long)&uStack0000000000000008 <= (long)__s)) goto LAB_ffffffff80460c4a;
    FUN_ffffffff80460c00();
  }
  FUN_ffffffff80460c10();
LAB_ffffffff80460c4a:
  for (uVar1 = __n >> 3; uVar1 != 0; uVar1 = uVar1 - 1) {
    *(undefined8 *)__s = 0;
    __s = (undefined8 *)((long)__s + 8);
  }
  for (uVar1 = __n & 7; uVar1 != 0; uVar1 = uVar1 - 1) {
    *(undefined1 *)__s = 0;
    __s = (undefined8 *)((long)__s + 1);
  }
  return;
}

