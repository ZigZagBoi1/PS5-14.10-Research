// apprestore_ecb480 @ ffffffff80ecb480  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/orbis_mdbg.c (inferred from neighbours) */

void apprestore_ecb480(undefined8 param_1,undefined4 param_2,undefined4 param_3)

{
  undefined8 *__ptr;
  
  __ptr = malloc(0x20);
  *__ptr = 5;
  __ptr[1] = param_1;
  __ptr[2] = CONCAT44(param_2,param_3);
  __ptr[3] = 0;
  FUN_ffffffff80ec80d0(__ptr,0x20);
  free(__ptr);
  return;
}

