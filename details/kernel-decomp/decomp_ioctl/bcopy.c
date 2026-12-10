// bcopy @ ffffffff80461810  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: manual */

void bcopy(void *__src,void *__dest,size_t __n)

{
  ulong uVar1;
  ulong extraout_RDX;
  undefined8 *puVar2;
  undefined8 *puVar3;
  undefined1 uStack0000000000000008;
  undefined1 auStack_88 [128];
  
  if (!CARRY8((ulong)__dest,__n)) {
    if (((undefined1 *)((long)__dest + __n) <= auStack_88 + 0x80) ||
       ((long)&uStack0000000000000008 <= (long)__dest)) goto LAB_ffffffff8046183a;
    __src = __dest;
    FUN_ffffffff80460c00();
    __dest = (void *)__n;
  }
  FUN_ffffffff80460c10();
  __n = extraout_RDX;
LAB_ffffffff8046183a:
  if ((ulong)((long)__dest - (long)__src) < __n) {
    uVar1 = __n & 7;
    puVar2 = (undefined8 *)((long)__src + __n);
    puVar3 = (undefined8 *)((long)__dest + __n);
    while( true ) {
      if (uVar1 == 0) break;
      uVar1 = uVar1 - 1;
      *(undefined1 *)((long)puVar3 + -1) = *(undefined1 *)((long)puVar2 + -1);
      puVar2 = (undefined8 *)((long)puVar2 + -1);
      puVar3 = (undefined8 *)((long)puVar3 + -1);
    }
    uVar1 = __n >> 3;
    while( true ) {
      puVar3 = puVar3 + -1;
      puVar2 = puVar2 + -1;
      if (uVar1 == 0) break;
      uVar1 = uVar1 - 1;
      *puVar3 = *puVar2;
    }
    return;
  }
  for (uVar1 = __n >> 3; uVar1 != 0; uVar1 = uVar1 - 1) {
    *(undefined8 *)__dest = *(undefined8 *)__src;
    __src = (undefined8 *)((long)__src + 8);
    __dest = (undefined8 *)((long)__dest + 8);
  }
  for (uVar1 = __n & 7; uVar1 != 0; uVar1 = uVar1 - 1) {
    *(undefined1 *)__dest = *(undefined1 *)__src;
    __src = (undefined8 *)((long)__src + 1);
    __dest = (undefined8 *)((long)__dest + 1);
  }
  return;
}

