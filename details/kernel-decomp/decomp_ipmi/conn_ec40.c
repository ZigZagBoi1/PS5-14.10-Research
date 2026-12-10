// conn_ec40 @ ffffffff8059ec40  (PS5 kernel 14.22, Ghidra decompilation)


int conn_ec40(long param_1,ulong param_2,int *param_3,uint *param_4,undefined8 *param_5)

{
  uint *puVar1;
  int iVar2;
  undefined4 uVar3;
  code *pcVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  ulong uVar8;
  undefined8 uVar9;
  ulong uVar10;
  long lVar11;
  long *in_GS_OFFSET;
  long local_50;
  long local_48;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  iVar2 = *(int *)(param_1 + 0x20);
  uVar3 = *(undefined4 *)(param_1 + 8);
  sx_xlock(*(undefined8 *)(param_1 + 0x28),0,0,0);
  lVar11 = *(long *)(param_1 + 0x28);
  uVar5 = *(uint *)(lVar11 + 0x20);
  if ((uVar5 & 0x10000000) != 0) {
    do {
      if ((uVar5 & 0x40) != 0) {
        uVar8 = (ulong)uVar5;
        iVar6 = 0x10;
        uVar5 = 0x14;
        uVar9 = 0xa0020320;
LAB_ffffffff8059f010:
        *(undefined8 *)(param_4 + 4) = uVar9;
        *param_4 = *param_4 | uVar5;
        *(ulong *)(param_4 + 2) = uVar8;
        sx_xunlock(*(undefined8 *)(param_1 + 0x28),0,0);
LAB_ffffffff8059f02b:
        ipmi_release_kid(uVar3,0x8004,0);
        iVar7 = iVar6;
        goto LAB_ffffffff8059f044;
      }
      *(uint *)(lVar11 + 0x20) = uVar5 | 0x40;
      *(undefined4 *)((long)param_5 + 0x24) = 6;
      *(undefined4 *)((long)param_5 + 0x2c) = *(undefined4 *)(*(long *)(param_1 + 0x28) + 0x38);
      *(byte *)(param_5 + 4) = *(byte *)(param_5 + 4) | 1;
      *param_5 = 0;
      param_5[1] = *(undefined8 *)(*(long *)(param_1 + 0x28) + 0x440);
      **(undefined8 **)(*(long *)(param_1 + 0x28) + 0x440) = param_5;
      *(undefined8 **)(*(long *)(param_1 + 0x28) + 0x440) = param_5;
      iVar6 = ipmi_release_kid(uVar3,0x8004,1);
      if (iVar6 == 1) {
        sx_xunlock(*(undefined8 *)(param_1 + 0x28),0,0);
        FUN_ffffffff80c7de80(param_1);
        ipmi_free_kid(param_1);
        iVar7 = 2;
        param_4[4] = 0;
        param_4[5] = 0;
        *(byte *)param_4 = (byte)*param_4 | 0x15;
        param_4[2] = 0;
        param_4[3] = 0;
        goto LAB_ffffffff8059f044;
      }
      iVar7 = FUN_ffffffff8076acb0(4);
      iVar6 = FUN_ffffffff80e322f0
                        (*(undefined8 *)(param_1 + 0x28),*(undefined8 *)(param_1 + 0x28),0x3000,
                         "IpmWIni",*param_3 * DAT_ffffffff83b603d0,0,0x100);
      if (iVar7 != -1) {
        FUN_ffffffff8076ada0(iVar7);
      }
      if (iVar6 == -1) {
        iVar6 = 4;
      }
      iVar7 = ipmi_acquire_kid(uVar3,0x8004,&local_50,0x3ffffff);
      if (iVar7 != 0) {
        param_4[4] = 0;
        param_4[5] = 0;
        *(byte *)param_4 = (byte)*param_4 | 0x16;
        param_4[2] = 0;
        param_4[3] = 0;
        goto LAB_ffffffff8059f044;
      }
      if (*(int *)(local_50 + 0x20) != iVar2) {
        iVar6 = 2;
        param_4[4] = 0;
        param_4[5] = 0;
        *(byte *)param_4 = (byte)*param_4 | 0x17;
        param_4[2] = 0;
        param_4[3] = 0;
        goto LAB_ffffffff8059f02b;
      }
      sx_xlock(*(undefined8 *)(param_1 + 0x28),0,0);
      puVar1 = (uint *)(*(long *)(param_1 + 0x28) + 0x20);
      *puVar1 = *puVar1 & 0xffffffbf;
      lVar11 = *(long *)(param_1 + 0x28);
      uVar5 = *(uint *)(lVar11 + 0x20);
      if ((uVar5 & 0x20000000) != 0) {
        iVar6 = 2;
        uVar5 = 0x18;
LAB_ffffffff8059ef69:
        uVar8 = 0;
        uVar9 = 0;
        goto LAB_ffffffff8059f010;
      }
      if ((uVar5 & 0xe000000) != 0) {
        FUN_ffffffff80a01050();
        FUN_ffffffff80a01710
                  (0xffffffff8059f05e,*(undefined8 *)(param_1 + 0x18),
                   *(undefined4 *)(*(long *)(param_1 + 0x28) + 0x20));
        FUN_ffffffff80ec8050
                  (4,"waitForIintialized(%s), unexpected connection status(0x%08x)",
                   *(undefined8 *)(param_1 + 0x18),*(undefined4 *)(*(long *)(param_1 + 0x28) + 0x20)
                  );
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      if ((*(byte *)(param_5 + 4) & 1) != 0) {
        FUN_ffffffff80e2d1d0(param_1,param_5);
        FUN_ffffffff8074b3f0(*(long *)(param_1 + 0x28) + 0x438);
        lVar11 = *(long *)(param_1 + 0x28);
        uVar5 = *(uint *)(lVar11 + 0x20);
      }
      if ((uVar5 & 0x10) != 0) {
        iVar6 = 0x55;
        *(uint *)(lVar11 + 0x20) = uVar5 & 0xffffffef;
        uVar5 = 0x19;
LAB_ffffffff8059f00c:
        uVar9 = 0;
        uVar8 = 0;
        goto LAB_ffffffff8059f010;
      }
      if ((char)uVar5 < '\0') {
        iVar6 = 0x10;
        *(uint *)(lVar11 + 0x20) = uVar5 & 0xffffff6f;
        uVar5 = 0x1e;
        goto LAB_ffffffff8059f00c;
      }
      if (iVar6 != 0) {
        uVar5 = 0x1a;
        goto LAB_ffffffff8059ef69;
      }
      if ((uVar5 & 0x1000000) != 0) {
        if (param_2 != 0) {
          FUN_ffffffff80cf7160(&local_48);
          uVar8 = local_40 / 1000 + local_48 * 1000000;
          uVar10 = param_2 - uVar8;
          if (param_2 < uVar8 || uVar10 == 0) {
            iVar6 = 0x23;
            uVar5 = 0x1b;
            goto LAB_ffffffff8059f00c;
          }
          *param_3 = (uint)(0x4189374bc6a7ef <
                           (uVar10 * 0x1cac083126e978d5 >> 3 | uVar10 * 0x1cac083126e978d5 << 0x3d))
                     + (int)(uVar10 / 1000);
          lVar11 = *(long *)(param_1 + 0x28);
        }
        break;
      }
      printf("[IPMIMGR](%d): ",0x187);
      printf("[0x%08x:%s] WARNING: waitForIintialized(), unexpected waking up.\n",
             *(undefined4 *)(*in_GS_OFFSET + 0x9c),*in_GS_OFFSET + 0x294);
      lVar11 = *(long *)(param_1 + 0x28);
      uVar5 = *(uint *)(lVar11 + 0x20);
    } while ((uVar5 & 0x10000000) != 0);
  }
  sx_xunlock(lVar11,0,0);
  iVar7 = 0;
LAB_ffffffff8059f044:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar7;
}

