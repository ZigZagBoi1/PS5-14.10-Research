// conn_finish_fa70 @ ffffffff8059fa70  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
conn_finish_fa70(long param_1,long param_2,int param_3,long *param_4,undefined4 *param_5,
                int *param_6,ushort *param_7,undefined4 *param_8,uint *param_9,int *param_10,
                undefined4 *param_11)

{
  uint uVar1;
  long lVar2;
  code *pcVar3;
  undefined4 uVar4;
  int iVar5;
  int iVar6;
  long *in_GS_OFFSET;
  
  iVar6 = *param_6;
  *param_10 = 0;
  *param_11 = 0;
  uVar1 = *(uint *)((long)param_4 + 0x14);
  if ((uVar1 & 1) == 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710(0xffffffff8059fd97,(long)param_3,(long)*(int *)((long)param_4 + 0x14));
    FUN_ffffffff80ec8050
              (0x1c,"syscallConnectWithWaitServer(0x%08x), flags=0x%08x",param_3,
               *(undefined4 *)((long)param_4 + 0x14));
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  if ((uVar1 & 0x400) == 0) {
    if ((uVar1 & 0x100) != 0) {
      if ((uVar1 & 0x200) == 0) {
        lVar2 = *(long *)(*(long *)(param_2 + 0x28) + 0x460);
        if (lVar2 == 0) {
          uVar4 = 0xffffffff;
        }
        else {
          uVar4 = *(undefined4 *)(lVar2 + 8);
        }
        *param_5 = uVar4;
        *(undefined1 *)(*(long *)(param_2 + 0x28) + 0x23) = 4;
        *param_8 = 1;
        *(byte *)((long)param_4 + 0x14) = *(byte *)((long)param_4 + 0x14) & 0xfe;
        lVar2 = *param_4;
        if (lVar2 == 0) {
          if (*(long **)param_4[1] != param_4) goto LAB_ffffffff8059fdd0;
          *(undefined8 **)(DAT_ffffffff8277e218 + 0x40) = (undefined8 *)param_4[1];
        }
        else {
          if (*(long **)(lVar2 + 8) != param_4) {
            FUN_ffffffff80a01050();
            FUN_ffffffff80a01880
                      (0xffffffff8059fe0d,param_4,*param_4,*(undefined8 *)(*param_4 + 8),param_4);
            FUN_ffffffff80ec8050
                      (0x20,
                       "Bad link in \"link\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                       ,param_4,*param_4,*(undefined8 *)(*param_4 + 8),param_4);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
          if (*(long **)param_4[1] != param_4) {
LAB_ffffffff8059fdd0:
            FUN_ffffffff80a01050();
            FUN_ffffffff80a017c0
                      (0xffffffff8059fdd0,param_4,(undefined8 *)param_4[1],*(undefined8 *)param_4[1]
                      );
            FUN_ffffffff80ec8050
                      (0x24,"Bad link in \"link\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                       param_4,(undefined8 *)param_4[1],*(undefined8 *)param_4[1]);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
          *(undefined8 **)(lVar2 + 8) = (undefined8 *)param_4[1];
        }
        *(long *)param_4[1] = *param_4;
        *(int *)(DAT_ffffffff8277e218 + 0x34) = *(int *)(DAT_ffffffff8277e218 + 0x34) + -1;
        uVar4 = 0;
        sx_xunlock(*(undefined8 *)(param_2 + 0x28),0,0);
        sx_xunlock(DAT_ffffffff8277e218,0,0);
        iVar6 = *(int *)((long)param_4 + 100);
      }
      else {
        sx_xunlock(*(long *)(param_2 + 0x28),0,0);
        sx_xunlock(DAT_ffffffff8277e218,0,0);
        iVar6 = *(int *)((long)param_4 + 100);
        *param_11 = 1;
        *param_10 = iVar6;
        FUN_ffffffff8074b640(param_2,"IpmRCR1");
        uVar4 = 1;
      }
      *(undefined4 *)param_7 = uVar4;
      ipmi_release_kid(param_3,0x8004,0);
      *param_6 = 0;
      *param_9 = *param_9 | (uint)*param_7;
      *(long *)(param_9 + 2) = (long)iVar6;
      return 0;
    }
    iVar5 = 0x55;
    if ((uVar1 & 0x1000) == 0) {
      iVar5 = iVar6;
    }
    if (iVar5 < 0x23) {
      if (iVar5 == 0) {
        printf("[IPMIMGR](%d): ",0x3b3);
        printf("[0x%08x:%s] WARNING: doRetryStep2(), unexpected waking up.\n",
               *(undefined4 *)(*in_GS_OFFSET + 0x9c),*in_GS_OFFSET + 0x294);
        *(undefined4 *)(param_1 + 0x398) = 1;
        param_9[4] = 0;
        param_9[5] = 0;
        *(byte *)param_9 = (byte)*param_9 | 0x12;
        param_9[2] = 1;
        param_9[3] = 0;
      }
      else {
        if (iVar5 != 4) goto LAB_ffffffff8059fe50;
        *(undefined4 *)(param_1 + 0x398) = 1;
        param_9[4] = 0;
        param_9[5] = 0;
        *(byte *)param_9 = (byte)*param_9 | 0xf;
        param_9[2] = 0;
        param_9[3] = 0;
      }
      *param_6 = 4;
      return 0xfffffffc;
    }
    if ((iVar5 != 0x55) && (iVar5 != 0x23)) {
LAB_ffffffff8059fe50:
      FUN_ffffffff80a01050();
      FUN_ffffffff80a00fa0(0xffffffff8059fe50,(long)iVar5);
      FUN_ffffffff80ec8050
                (0x28,"syscallConnectWithWaitServer(), do not reach here.(sysRet=%d)",iVar5);
                    /* WARNING: Does not return */
      pcVar3 = (code *)invalidInstructionException();
      (*pcVar3)();
    }
    sx_xunlock(*(undefined8 *)(param_2 + 0x28),0,0);
    sx_xunlock(DAT_ffffffff8277e218,0,0);
    FUN_ffffffff8074b640(param_2,"IpmRCR2");
    ipmi_release_kid(param_3,0x8004,0);
    param_9[4] = 0;
    param_9[5] = 0;
    *(byte *)param_9 = (byte)*param_9 | 0xe;
    param_9[2] = 0;
    param_9[3] = 0;
    *param_6 = iVar5;
  }
  else {
    *param_6 = *(int *)((long)param_4 + 100);
    sx_xunlock(*(undefined8 *)(param_2 + 0x28),0,0);
    sx_xunlock(DAT_ffffffff8277e218,0,0);
    FUN_ffffffff8074b640(param_2,"IpmRCR0");
    ipmi_release_kid(param_3,0x8004,0);
    param_9[4] = 0xa0020320;
    param_9[5] = 0;
    *(byte *)param_9 = (byte)*param_9 | 0xd;
    param_9[2] = 0;
    param_9[3] = 0;
  }
  return 0xffffffff;
}

