// ioctl__crepo @ ffffffff805cbe70  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__crepo(undefined8 param_1,long param_2,int *param_3)

{
  uint uVar1;
  undefined8 uVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  void *__ptr;
  undefined8 uVar6;
  long lVar7;
  ulong __size;
  undefined4 *puVar8;
  undefined4 *puVar9;
  undefined8 *in_GS_OFFSET;
  byte bVar10;
  uint *local_258;
  undefined8 *local_250;
  undefined4 local_21c;
  uint local_218 [2];
  uint local_210;
  void *local_208;
  void *local_200;
  undefined4 local_1f8;
  undefined1 local_1d8 [256];
  undefined8 local_d8;
  uint **local_d0;
  undefined4 local_a8 [4];
  undefined1 local_98 [96];
  long local_38;
  
  bVar10 = 0;
  local_38 = __stack_chk_guard;
  if (param_2 - 0xc2084301U < 2) {
    uVar1 = param_3[2];
    __size = (ulong)uVar1;
    iVar5 = -0x16;
    if ((0xffffe00e < uVar1 - 0x2001) && ((uVar1 & 0xf) == 0)) {
      uVar6 = *(undefined8 *)(param_3 + 4);
      uVar2 = *(undefined8 *)(param_3 + 6);
      __ptr = malloc(__size);
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar4 = copyin(uVar6,__ptr,__size);
      iVar5 = -0xe;
      if (iVar4 == 0) {
        iVar5 = -0x16;
        if ((uVar1 & 0xf) == 0) {
          local_258 = local_218;
          local_250 = &local_d8;
          local_d0 = &local_258;
          local_d8 = 0;
          puVar8 = &DAT_ffffffff81747830;
          puVar9 = local_a8;
          for (lVar7 = 0x1c; lVar7 != 0; lVar7 = lVar7 + -1) {
            *puVar9 = *puVar8;
            puVar8 = puVar8 + (ulong)bVar10 * -2 + 1;
            puVar9 = puVar9 + (ulong)bVar10 * -2 + 1;
          }
          memcpy(local_98,&DAT_ffffffff817478a0,0x10);
          iVar5 = FUN_ffffffff805df480(&local_21c,local_a8);
          if (iVar5 == 0) {
            local_218[0] = (uint)(param_2 == 0xc2084301) << 0xb | 0x101000;
            local_1f8 = local_21c;
            local_210 = uVar1;
            local_208 = __ptr;
            local_200 = __ptr;
            memcpy(local_1d8,&DAT_ffffffff81747820,0x10);
            iVar5 = FUN_ffffffff804f12d0(&local_258);
            FUN_ffffffff805df490(local_21c);
            if (iVar5 == 0) {
              iVar4 = FUN_ffffffff805cc0d0(__ptr,uVar2,__size);
              iVar5 = -0xe;
              if (iVar4 == 0) {
                iVar5 = 0;
              }
            }
          }
        }
      }
      free(__ptr);
    }
  }
  else {
    uVar6 = 0xfffffffd;
    if (param_2 != 0x42084303) goto LAB_ffffffff805cc0a0;
    memcpy(param_3 + 2,&DAT_ffffffff81c941e4,0x10);
    iVar5 = 0;
  }
  uVar6 = 0;
  *param_3 = iVar5;
LAB_ffffffff805cc0a0:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar6;
}

