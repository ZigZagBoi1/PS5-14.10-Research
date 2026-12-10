// ioctl__ncdt @ ffffffff8074d540  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__ncdt(undefined8 param_1,long param_2,long param_3)

{
  code *pcVar1;
  int iVar2;
  void *__ptr;
  undefined8 uVar3;
  ulong *in_GS_OFFSET;
  int local_130;
  undefined2 local_12a;
  undefined1 local_128 [176];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [4];
  undefined1 local_54 [12];
  undefined1 local_48 [16];
  long local_38;
  
  local_38 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff837c9eb8,0,0,0);
  uVar3 = 0xfffffffd;
  if (param_2 < 0xc04c4e01) {
    if (param_2 == 0x404c4e02) {
      if (param_3 == 0) {
        local_130 = -0x16;
      }
      else {
        local_130 = FUN_ffffffff8074d900(local_78);
        if (local_130 == 0) {
          iVar2 = FUN_ffffffff80aaa4e0(local_48,0x10);
          local_130 = -5;
          if (iVar2 == 0) {
            iVar2 = FUN_ffffffff80a13b00(local_128,local_78,0x80);
            local_130 = -5;
            if (iVar2 == 10) {
              iVar2 = FUN_ffffffff80a14250(param_3,local_48,local_128,10);
              local_130 = (uint)(iVar2 == 0) * 5 + -5;
            }
            FUN_ffffffff80a80890(local_48,0,0x10);
            FUN_ffffffff80a80890(local_78,0,0x10);
            FUN_ffffffff80a80890(local_128,0,0xb0);
          }
        }
      }
    }
    else {
      if (param_2 != 0x404c4e04) goto LAB_ffffffff8074d820;
      local_130 = FUN_ffffffff80ec77e0(param_3);
    }
  }
  else if (param_2 == 0xc04c4e01) {
    local_130 = -0x16;
    if (((((param_3 + 0x44 != 0) && (param_3 + 0x40 != 0)) && (param_3 + 0x30 != 0)) &&
        ((param_3 + 0x20 != 0 && (param_3 != 0)))) && (param_3 + 0x10 != 0)) {
      __ptr = malloc(0x32);
      local_130 = FUN_ffffffff8074d900(local_48);
      if (local_130 == 0) {
        iVar2 = FUN_ffffffff80a13b00(local_128,local_48,0x80);
        local_130 = -5;
        if (iVar2 == 10) {
          local_12a = 0x1000;
          memcpy(__ptr,&local_12a,2);
          memcpy((long)__ptr + 2,local_48,0x10);
          iVar2 = FUN_ffffffff80a14290((long)__ptr + 0x12,param_3,local_128,10);
          if (((iVar2 == 0) &&
              (iVar2 = FUN_ffffffff80a14290((long)__ptr + 0x22,param_3 + 0x10,local_128,10),
              iVar2 == 0)) &&
             (local_130 = FUN_ffffffff8074da40(local_48,__ptr,local_78), local_130 == 0)) {
            memcpy(param_3 + 0x20,local_78,0x10);
            memcpy(param_3 + 0x30,local_68,0x10);
            memcpy(param_3 + 0x40,local_58,4);
            memcpy(param_3 + 0x44,local_54,4);
            local_130 = 0;
          }
        }
      }
      FUN_ffffffff80a80890(local_48,0,0x10);
      FUN_ffffffff80a80890(local_128,0,0xb0);
      FUN_ffffffff80a80890(local_78,0,0x30);
      free(__ptr);
    }
  }
  else {
    if (param_2 != 0xc04c4e03) goto LAB_ffffffff8074d820;
    local_130 = FUN_ffffffff80ec7a50
                          (param_3,param_3 + 0x10,param_3 + 0x20,param_3 + 0x30,param_3 + 0x40,
                           param_3 + 0x44);
  }
  uVar3 = 0;
  *(int *)(param_3 + 0x48) = local_130;
LAB_ffffffff8074d820:
  if ((DAT_ffffffff837c9ed0 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    sx_xunlock();
  }
  else {
    sx_sunlock(&DAT_ffffffff837c9eb8,0,0);
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

