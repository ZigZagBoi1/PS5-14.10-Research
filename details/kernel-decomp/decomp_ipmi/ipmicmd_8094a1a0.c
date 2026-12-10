// ipmicmd_8094a1a0 @ ffffffff8094a1a0  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_8094a1a0(int param_1,long *param_2,int *param_3)

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  ulong uVar4;
  void *__ptr;
  int *__ptr_00;
  long lVar5;
  long lVar6;
  ulong uVar7;
  long *plVar8;
  int iVar9;
  ulong uVar10;
  undefined8 *in_GS_OFFSET;
  int *local_78;
  uint local_60;
  uint local_5c;
  long local_58;
  uint local_50;
  int local_4c;
  long local_48;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_50 = 0;
  local_5c = 0;
  uVar4 = 0x16;
  uVar10 = (ulong)*(uint *)(param_2 + 1);
  local_4c = param_1;
  if (*param_2 == 0) {
    if (uVar10 != 0) goto LAB_ffffffff8094a5a2;
LAB_ffffffff8094a308:
    __ptr = (void *)0x0;
    if (param_1 == 0x7fffffff) goto LAB_ffffffff8094a22e;
LAB_ffffffff8094a317:
    __ptr_00 = &local_4c;
    local_5c = 1;
    local_78 = (int *)0x0;
LAB_ffffffff8094a335:
    local_50 = 0;
    iVar9 = 0;
    uVar4 = 0;
    uVar10 = 0;
    do {
      local_60 = ipmi_acquire_kid(__ptr_00[uVar10],0x8004,&local_58,0x7ffffff);
      if (local_60 == 0) {
        FUN_ffffffff80e78f30(*(undefined8 *)(local_58 + 0x28),0,0,0);
        FUN_ffffffff80cf7160(&local_48);
        lVar6 = *(long *)(local_58 + 0x28);
        plVar8 = *(long **)(lVar6 + 0x438);
        if (plVar8 != (long *)0x0) {
          uVar7 = local_40 / 1000 + local_48 * 1000000;
          do {
            iVar9 = iVar9 + 1;
            if ((ulong)((long)iVar9 * 0x40) <= (ulong)*(uint *)(param_2 + 1)) {
              lVar5 = uVar4 * 0x40;
              *(undefined4 *)((long)__ptr + lVar5) = *(undefined4 *)(plVar8[3] + 0x9c);
              *(undefined4 *)((long)__ptr + lVar5 + 4) =
                   *(undefined4 *)(*(long *)(plVar8[3] + 8) + 0xbc);
              *(int *)((long)__ptr + lVar5 + 8) = __ptr_00[uVar10];
              *(undefined4 *)((long)__ptr + lVar5 + 0xc) = *(undefined4 *)((long)plVar8 + 0x2c);
              lVar6 = 0;
              if ((ulong)plVar8[2] <= uVar7) {
                lVar6 = uVar7 - plVar8[2];
              }
              *(long *)((long)__ptr + lVar5 + 0x30) = lVar6;
              *(undefined4 *)((long)__ptr + lVar5 + 0x38) = *(undefined4 *)((long)plVar8 + 0x24);
              *(int *)((long)__ptr + lVar5 + 0x3c) = (int)plVar8[5];
              FUN_ffffffff80b67ac0((long)__ptr + lVar5 + 0x10,*(undefined8 *)(local_58 + 0x18),0x20)
              ;
              local_50 = local_50 + 1;
              uVar4 = (ulong)local_50;
            }
            plVar8 = (long *)*plVar8;
          } while (plVar8 != (long *)0x0);
          lVar6 = *(long *)(local_58 + 0x28);
        }
        FUN_ffffffff80e798b0(lVar6,0,0);
        FUN_ffffffff80817330(__ptr_00[uVar10],0x8004,0);
      }
      uVar10 = uVar10 + 1;
    } while (uVar10 < local_5c);
    lVar6 = uVar4 << 6;
LAB_ffffffff8094a4d2:
    lVar5 = *param_2;
    if (lVar5 == 0) {
LAB_ffffffff8094a510:
      lVar6 = param_2[2];
      if (lVar6 == 0) {
        uVar4 = (ulong)local_60;
      }
      else {
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        uVar3 = copyout(&local_50,lVar6,4);
        if (uVar3 != 0) {
          local_60 = uVar3;
        }
        uVar4 = (ulong)local_60;
      }
    }
    else {
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar4 = copyout(__ptr,lVar5,lVar6);
      if ((int)uVar4 == 0) goto LAB_ffffffff8094a510;
    }
    __ptr_00 = local_78;
    if (local_78 != (int *)0x0) {
LAB_ffffffff8094a570:
      uVar4 = uVar4 & 0xffffffff;
      free(__ptr_00);
    }
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 1)) goto LAB_ffffffff8094a5a2;
    if (uVar10 == 0) goto LAB_ffffffff8094a308;
    __ptr = malloc(uVar10);
    if (__ptr == (void *)0x0) {
      uVar4 = 0x23;
      goto LAB_ffffffff8094a5a2;
    }
    if (param_1 != 0x7fffffff) goto LAB_ffffffff8094a317;
LAB_ffffffff8094a22e:
    iVar9 = 0;
    iVar2 = FUN_ffffffff805a23e0(DAT_ffffffff8277e210,0x8004,0,0,0);
    while (iVar2 != -1) {
      __ptr_00 = malloc((long)iVar2 << 2);
      if (__ptr_00 == (int *)0x0) {
        uVar4 = 0x23;
        goto joined_r0xffffffff8094a5c6;
      }
      local_5c = 0;
      uVar3 = FUN_ffffffff805a23e0
                        (DAT_ffffffff8277e210,0x8004,__ptr_00,(long)iVar2 << 2 & 0xffffffff,
                         &local_5c);
      if (uVar3 == 0xffffffff) {
        iVar9 = 0;
        uVar4 = 0x16;
        goto LAB_ffffffff8094a570;
      }
      if (uVar3 == local_5c) {
        local_50 = 0;
        local_78 = __ptr_00;
        if (uVar3 != 0) goto LAB_ffffffff8094a335;
        lVar6 = 0;
        iVar9 = 0;
        local_60 = 0;
        goto LAB_ffffffff8094a4d2;
      }
      free(__ptr_00);
      iVar2 = FUN_ffffffff805a23e0(DAT_ffffffff8277e210,0x8004,0,0,0);
    }
    iVar9 = 0;
    uVar4 = 0x16;
  }
joined_r0xffffffff8094a5c6:
  if (__ptr != (void *)0x0) {
    uVar4 = uVar4 & 0xffffffff;
    free(__ptr);
  }
  if ((int)uVar4 == 0) {
    uVar4 = 0;
    *param_3 = iVar9;
  }
LAB_ffffffff8094a5a2:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar4;
}

