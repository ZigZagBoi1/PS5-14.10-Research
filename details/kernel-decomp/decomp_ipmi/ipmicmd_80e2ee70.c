// ipmicmd_80e2ee70 @ ffffffff80e2ee70  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_80e2ee70(undefined4 param_1,long param_2,int *param_3)

{
  uint uVar1;
  long lVar2;
  code *pcVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  undefined4 uVar7;
  ulong uVar8;
  long *__ptr;
  void *__ptr_00;
  void *pvVar9;
  void *pvVar10;
  uint uVar11;
  ulong __size;
  int iVar12;
  long *plVar13;
  undefined8 *in_GS_OFFSET;
  undefined8 *local_a8;
  int local_80;
  void *local_78;
  undefined4 local_6c;
  undefined8 local_68;
  uint local_60;
  uint local_5c [5];
  undefined1 local_48 [16];
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar8 = 0x16;
  __size = (ulong)*(uint *)(param_2 + 0x10);
  if (*(long *)(param_2 + 8) == 0) {
    if (__size != 0) goto LAB_ffffffff80e2f774;
LAB_ffffffff80e2f068:
    local_80 = 0x33438;
    bVar4 = true;
    local_a8 = (undefined8 *)0x0;
    local_6c = 0;
LAB_ffffffff80e2f08c:
    uVar7 = local_6c;
    lVar2 = *(long *)(param_2 + 8);
    if (lVar2 != 0) {
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar8 = copyout(local_a8,lVar2,uVar7);
      if ((int)uVar8 != 0) goto LAB_ffffffff80e2f75d;
    }
    lVar2 = *(long *)(param_2 + 0x18);
    if (lVar2 == 0) {
LAB_ffffffff80e2f103:
      *param_3 = local_80;
      uVar8 = 0;
    }
    else {
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar8 = copyout(&local_6c,lVar2,4);
      if ((int)uVar8 == 0) goto LAB_ffffffff80e2f103;
    }
    if (bVar4) goto LAB_ffffffff80e2f774;
  }
  else {
    if (0x100000 < *(uint *)(param_2 + 0x10)) goto LAB_ffffffff80e2f774;
    if (__size == 0) goto LAB_ffffffff80e2f068;
    local_a8 = malloc(__size);
    if (local_a8 == (undefined8 *)0x0) {
      uVar8 = 0x23;
      goto LAB_ffffffff80e2f774;
    }
    uVar1 = *(uint *)(param_2 + 0x10);
    local_80 = -0x7ffdffea;
    if (0xfff33436 < uVar1 - 0x100001) {
      uVar11 = uVar1 - 0x28;
      __ptr = malloc((ulong)uVar11);
      if (__ptr != (long *)0x0) {
        *__ptr = 0;
        __ptr_00 = malloc(0x9600);
        if (__ptr_00 == (void *)0x0) {
          local_80 = -0x7ffdffdd;
LAB_ffffffff80e2f156:
          free(__ptr);
LAB_ffffffff80e2f165:
          if (local_80 < 0) goto LAB_ffffffff80e2f759;
        }
        else {
          pvVar9 = malloc(0x12c00);
          if (pvVar9 == (void *)0x0) {
            local_80 = -0x7ffdffdd;
            goto LAB_ffffffff80e2f14a;
          }
          plVar13 = __ptr + 1;
          local_5c[4] = 0;
          local_5c[3] = 0;
          iVar5 = FUN_ffffffff80e2bd90(0x7fffffff,__ptr_00,0x9600,local_5c + 4,pvVar9,local_5c + 3);
          iVar12 = (int)__ptr;
          if (0 < iVar5) {
            if ((ulong)local_5c[3] != 0) {
              uVar8 = (ulong)(local_5c[3] + 7 & 0xfffffff8);
              if (uVar8 + 0x10 <= (ulong)(uVar1 - 0x30)) {
                __ptr[1] = 4;
                __ptr[2] = (ulong)local_5c[3];
                FUN_ffffffff80460ce0(__ptr + 3,pvVar9);
                *__ptr = *__ptr + 1;
                plVar13 = (long *)((long)__ptr + uVar8 + 0x18);
                goto LAB_ffffffff80e2f002;
              }
LAB_ffffffff80e2f031:
              free(pvVar9);
              local_80 = -0x7ffdffc9;
              goto LAB_ffffffff80e2f14a;
            }
LAB_ffffffff80e2f002:
            uVar8 = (ulong)local_5c[4];
            if (uVar8 != 0) {
              if ((ulong)((iVar12 - (int)plVar13) + uVar11) < uVar8 * 0x30 + 0x10)
              goto LAB_ffffffff80e2f031;
              pvVar10 = __ptr_00;
              do {
                *plVar13 = 0;
                plVar13[1] = 0x30;
                FUN_ffffffff80460ce0(plVar13 + 2,pvVar10,0x30);
                plVar13 = plVar13 + 8;
                pvVar10 = (void *)((long)pvVar10 + 0x30);
                *__ptr = *__ptr + 1;
                uVar8 = uVar8 - 1;
              } while (uVar8 != 0);
            }
          }
          free(pvVar9);
          free(__ptr_00);
          __ptr_00 = malloc(0x7000);
          if (__ptr_00 == (void *)0x0) {
            local_80 = -0x7ffdffdd;
            goto LAB_ffffffff80e2f156;
          }
          local_5c[1] = 0xffffffff;
          local_5c[2] = 0;
          iVar5 = FUN_ffffffff80e2cc60(local_5c + 1,__ptr_00,0x7000,local_5c + 2);
          if (0 < iVar5) {
            local_80 = -0x7ffdffc9;
            if ((iVar12 - (int)plVar13) + uVar11 < 0x10) {
LAB_ffffffff80e2f14a:
              free(__ptr_00);
              goto LAB_ffffffff80e2f156;
            }
            *plVar13 = 5;
            plVar13[1] = 4;
            FUN_ffffffff80460ce0(plVar13 + 2,local_5c + 1,4);
            *__ptr = *__ptr + 1;
            plVar13 = plVar13 + 3;
            if ((ulong)local_5c[2] != 0) {
              if ((ulong)((iVar12 - (int)plVar13) + uVar11) < (ulong)local_5c[2] * 0x70 + 0x10)
              goto LAB_ffffffff80e2f14a;
              uVar8 = 0;
              pvVar9 = __ptr_00;
              do {
                *plVar13 = 6;
                plVar13[1] = 0x70;
                FUN_ffffffff80460ce0(plVar13 + 2,pvVar9,0x70);
                plVar13 = plVar13 + 0x10;
                uVar8 = uVar8 + 1;
                pvVar9 = (void *)((long)pvVar9 + 0x70);
                *__ptr = *__ptr + 1;
              } while (uVar8 < local_5c[2]);
            }
          }
          do {
            free(__ptr_00);
            uVar6 = FUN_ffffffff80e2e540(0,0,0);
            if ((int)uVar6 < 1) goto LAB_ffffffff80e2f426;
            __ptr_00 = malloc((ulong)uVar6 << 6);
            if (__ptr_00 == (void *)0x0) goto LAB_ffffffff80e2f69d;
            local_5c[0] = 0;
            uVar6 = FUN_ffffffff80e2e540(__ptr_00,(ulong)uVar6 << 6 & 0xffffffff,local_5c);
            if ((int)uVar6 < 1) goto LAB_ffffffff80e2f416;
          } while (local_5c[0] < uVar6);
          if ((ulong)((iVar12 - (int)plVar13) + uVar11) < ((ulong)local_5c[0] << 6 | 0x10)) {
LAB_ffffffff80e2f4ef:
            local_80 = -0x7ffdffc9;
            goto LAB_ffffffff80e2f6fc;
          }
          uVar8 = 0;
          pvVar9 = __ptr_00;
          do {
            *plVar13 = 7;
            plVar13[1] = 0x40;
            FUN_ffffffff80460ce0(plVar13 + 2,pvVar9,0x40);
            plVar13 = plVar13 + 10;
            uVar8 = uVar8 + 1;
            pvVar9 = (void *)((long)pvVar9 + 0x40);
            *__ptr = *__ptr + 1;
          } while (uVar8 < local_5c[0]);
LAB_ffffffff80e2f416:
          free(__ptr_00);
LAB_ffffffff80e2f426:
          uVar6 = FUN_ffffffff8094a610(param_1,0,0,0);
          if (0 < (int)uVar6) {
LAB_ffffffff80e2f443:
            __ptr_00 = malloc((ulong)uVar6 * 0x30);
            if (__ptr_00 != (void *)0x0) {
              local_60 = 0;
              uVar6 = FUN_ffffffff8094a610
                                (param_1,__ptr_00,(ulong)uVar6 * 0x30 & 0xffffffff,&local_60);
              if ((int)uVar6 < 1) goto LAB_ffffffff80e2f54a;
              if (local_60 < uVar6) goto code_r0xffffffff80e2f48a;
              if ((ulong)local_60 * 0x30 + 0x10 <= (ulong)(uVar11 + (iVar12 - (int)plVar13))) {
                uVar8 = 0;
                pvVar9 = __ptr_00;
                do {
                  *plVar13 = 8;
                  plVar13[1] = 0x30;
                  FUN_ffffffff80460ce0(plVar13 + 2,pvVar9,0x30);
                  *__ptr = *__ptr + 1;
                  plVar13 = plVar13 + 8;
                  uVar8 = uVar8 + 1;
                  pvVar9 = (void *)((long)pvVar9 + 0x30);
                } while (uVar8 < local_60);
LAB_ffffffff80e2f54a:
                free(__ptr_00);
                goto LAB_ffffffff80e2f55a;
              }
              goto LAB_ffffffff80e2f4ef;
            }
            goto LAB_ffffffff80e2f69d;
          }
LAB_ffffffff80e2f55a:
          iVar12 = (int)plVar13 - iVar12;
          iVar5 = FUN_ffffffff80babcb0(iVar12);
          uVar11 = iVar5 + 0x1fU & 0xfffffff0;
          if ((uVar11 == 0) || (__ptr_00 = malloc((ulong)uVar11), __ptr_00 == (void *)0x0)) {
LAB_ffffffff80e2f69d:
            local_80 = -0x7ffdffdd;
LAB_ffffffff80e2f708:
            if (__ptr != (long *)0x0) goto LAB_ffffffff80e2f156;
            goto LAB_ffffffff80e2f165;
          }
          iVar5 = FUN_ffffffff80babce0();
          pvVar9 = malloc((long)iVar5);
          if (pvVar9 == (void *)0x0) {
            local_80 = -0x7ffdffdd;
LAB_ffffffff80e2f6fc:
            free(__ptr_00);
            goto LAB_ffffffff80e2f708;
          }
          uVar7 = FUN_ffffffff80babcb0(iVar12);
          uVar11 = FUN_ffffffff80babcf0(pvVar9,__ptr,(long)__ptr_00 + 0x10,iVar12,uVar7,1);
          if (uVar11 == 0) {
            local_80 = -0x7ffdffdd;
LAB_ffffffff80e2f6cf:
            free(pvVar9);
            goto LAB_ffffffff80e2f6fc;
          }
          free(pvVar9);
          free(__ptr);
          FUN_ffffffff80460ce0(__ptr_00,"SIEIPMIS",8);
          uVar8 = (ulong)(uVar11 + 0x1f & 0xfffffff0);
          *(ulong *)((long)__ptr_00 + 8) = (ulong)uVar11;
          pvVar9 = malloc(uVar8);
          if (pvVar9 == (void *)0x0) {
            local_80 = -0x7ffdffdd;
            __ptr = (long *)0x0;
            goto LAB_ffffffff80e2f6fc;
          }
          local_68 = 0xffffffffffffffff;
          bzero(local_48,0x10);
          local_80 = FUN_ffffffff80e2ebe0(__ptr_00,uVar8,pvVar9,local_48,&local_68);
          if (local_80 != 0) {
            __ptr = (long *)0x0;
            goto LAB_ffffffff80e2f6cf;
          }
          free(__ptr_00);
          if ((ulong)uVar1 < uVar8 + 0x18) {
            free(pvVar9);
            local_80 = -0x7ffdffc9;
            goto LAB_ffffffff80e2f759;
          }
          *local_a8 = local_68;
          FUN_ffffffff80460ce0(local_a8 + 1,local_48,0x10);
          FUN_ffffffff80460ce0(local_a8 + 3,pvVar9,uVar8);
          free(pvVar9);
          local_80 = 0;
          local_6c = (undefined4)(uVar8 + 0x18);
        }
        bVar4 = false;
        goto LAB_ffffffff80e2f08c;
      }
      local_80 = -0x7ffdffdd;
    }
LAB_ffffffff80e2f759:
    *param_3 = local_80;
    uVar8 = 0;
  }
LAB_ffffffff80e2f75d:
  uVar8 = uVar8 & 0xffffffff;
  free(local_a8);
LAB_ffffffff80e2f774:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar8;
code_r0xffffffff80e2f48a:
  free(__ptr_00);
  uVar6 = FUN_ffffffff8094a610(param_1,0,0,0);
  if ((int)uVar6 < 1) goto LAB_ffffffff80e2f55a;
  goto LAB_ffffffff80e2f443;
}

