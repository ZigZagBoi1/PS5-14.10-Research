// ipmicmd_8059de50 @ ffffffff8059de50  (PS5 kernel 14.22, Ghidra decompilation)


ulong ipmicmd_8059de50(long param_1,int param_2,long *param_3,undefined4 *param_4)

{
  uint *puVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  uint uVar8;
  ulong uVar9;
  uint uVar10;
  char *pcVar11;
  undefined8 uVar12;
  ulong uVar13;
  undefined4 uVar14;
  long *plVar15;
  long *in_GS_OFFSET;
  ulong local_148;
  ulong local_140;
  int local_128;
  int local_124;
  long local_120;
  int local_114;
  long local_110;
  long local_108;
  long local_100;
  int local_f4;
  uint local_f0;
  undefined4 local_ec;
  undefined4 local_e8;
  uint local_e4;
  undefined1 local_e0 [32];
  byte local_c0;
  ulong local_b0;
  ulong local_a8;
  long local_a0;
  int local_98;
  undefined4 uStack_94;
  long local_90;
  long local_88;
  undefined4 local_80;
  int iStack_7c;
  undefined1 local_58;
  undefined7 uStack_57;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_a0 = 0;
  local_a8 = 0;
  local_b0 = 0x4000000;
  local_e4 = 0;
  local_e8 = 0xffffffff;
  local_ec = 0xffffffff;
  local_100 = 0;
  local_108 = 0;
  local_110 = 0;
  local_114 = 0;
  local_120 = 0;
  local_124 = 0;
  local_128 = 0;
  FUN_ffffffff8074b350(local_e0);
  local_58 = 0;
  if (param_3[2] == 0) {
    uVar9 = param_3[1];
    local_140 = 0x16;
    uVar13 = 0x4000000;
LAB_ffffffff8059e025:
    local_a0 = 0xa002031f;
    local_e4 = (uint)local_140;
    uVar10 = local_e4 + 0x80020000;
    uVar8 = 0xffffffff;
    local_a8 = uVar9;
    uVar14 = 0xffffffff;
  }
  else {
    lVar7 = param_3[3];
    uVar9 = param_3[1];
    if (*param_3 == 0) {
      if (uVar9 == 0) goto LAB_ffffffff8059dfb2;
      local_b0 = CONCAT44(local_b0._4_4_,0x4000002);
      local_140 = 0x16;
      uVar13 = 0x4000002;
      goto LAB_ffffffff8059e025;
    }
    if (uVar9 - 0x2001 < 0xffffffffffffe000) {
      local_140 = 0x16;
      uVar13 = 0x4000001;
      local_b0 = CONCAT44(local_b0._4_4_,0x4000001);
      goto LAB_ffffffff8059e025;
    }
LAB_ffffffff8059dfb2:
    local_f4 = 0;
    if (lVar7 == 0) {
      iVar5 = 0;
      local_148 = 0;
    }
    else {
      iVar5 = 0;
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar4 = copyin(lVar7,&local_f0,4);
      uVar8 = local_f0;
      if (iVar4 != 0) {
        uVar9 = param_3[3];
        local_b0 = CONCAT44(local_b0._4_4_,0x4000003);
        local_140 = 0xe;
        uVar13 = 0x4000003;
        goto LAB_ffffffff8059e025;
      }
      uVar9 = (ulong)local_f0;
      if (uVar9 == 0) {
        local_148 = 0;
      }
      else {
        FUN_ffffffff80cf7160(&local_88);
        local_148 = local_88 * 1000000 + uVar9 + CONCAT44(iStack_7c,local_80) / 1000;
        iVar5 = (uVar8 / 1000 + 1) -
                (uint)((uVar8 * 0x26e978d5 >> 3 | uVar8 * -0x60000000) < 0x418938);
        local_f4 = iVar5;
      }
    }
    local_e4 = ipmi_acquire_kid(param_2,0x8004,&local_108,0x3ffffff);
    if (local_e4 == 0) {
      uVar14 = *(undefined4 *)(local_108 + 0x20);
      FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_108 + 0x18),0x20);
      FUN_ffffffff80e2b5f0
                (param_1,0x2704,0xffffffff,param_2,0xffffffff,iVar5,*(undefined4 *)(param_1 + 0x398)
                 ,0,&local_58);
      iVar4 = FUN_ffffffff80d2f940();
      pcVar3 = DAT_ffffffff83e369a0;
      if ((iVar4 != 0) && (DAT_ffffffff82ef1010 != 0)) {
        if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
                -(long)DAT_ffffffff83e369a0 << 0x3d)) {
          FUN_ffffffff80658740(&DAT_ffffffff81cde500,DAT_ffffffff83e369a0);
        }
        (*pcVar3)(8,2,0x2704,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
                  (ulong)(uint)(param_2 << 0x10) + 0xffff0000ffff,
                  CONCAT44(*(undefined4 *)(param_1 + 0x398),iVar5),0);
      }
      if (*(int *)(param_1 + 0x398) == 1) {
        *(undefined4 *)(param_1 + 0x398) = 0;
        FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
        FUN_ffffffff80e78f30(*(undefined8 *)(local_108 + 0x28),0,0,0);
        uVar10 = *(uint *)(*(long *)(local_108 + 0x28) + 0x20);
        if ((uVar10 & 0x2000400) != 0x2000000) {
          uVar8 = 0xffffffff;
          local_a0 = 0;
          local_b0 = CONCAT44(local_b0._4_4_,0x4000005);
          local_e4 = 0x25;
          if ((uVar10 & 0x11000000) == 0) {
            local_e4 = 0x10;
          }
          local_a8 = (ulong)uVar10;
          goto LAB_ffffffff8059e7f3;
        }
        *(uint *)(*(long *)(local_108 + 0x28) + 0x20) = uVar10 | 0x400;
        plVar15 = (long *)(DAT_ffffffff8277e218 + 0x38);
        do {
          plVar15 = (long *)*plVar15;
          if (plVar15 == (long *)0x0) {
            local_e4 = 3;
            FUN_ffffffff80a01050();
            FUN_ffffffff80a01710(0xffffffff8059eb23,"syscallConnectWithWaitServer",(long)param_2);
            pcVar11 = "%s(0x%08x), could not find ConnectRequest";
            uVar12 = 0x2c;
            iVar5 = param_2;
            goto LAB_ffffffff8059eb5a;
          }
        } while (*(int *)(plVar15 + 3) != param_2);
        local_e4 = 0;
        uVar8 = 0xffffffff;
        local_110 = (long)plVar15;
        if ((*(byte *)((long)plVar15 + 0x15) & 5) == 0) {
LAB_ffffffff8059e434:
          iVar5 = FUN_ffffffff8059f760
                            (local_108,param_2,uVar14,plVar15,uVar8,iVar5,&local_100,&local_120,
                             local_e0,&local_e4,&local_b0);
          if (iVar5 != 0) {
            puVar1 = (uint *)(*(long *)(local_108 + 0x28) + 0x20);
            *puVar1 = *puVar1 & 0xfffffbff;
            if (iVar5 == -4) goto LAB_ffffffff8059e7f3;
            if (iVar5 == -2) goto LAB_ffffffff8059e830;
            if (iVar5 != -1) {
              FUN_ffffffff80a01050();
              FUN_ffffffff80a00fa0(0xffffffff8059e4bb,(long)iVar5);
              uVar12 = 0x3c;
              goto LAB_ffffffff8059e719;
            }
            goto LAB_ffffffff8059e841;
          }
        }
        iVar5 = FUN_ffffffff8059fa70
                          (param_1,local_108,param_2,plVar15,&local_ec,&local_e4,&local_e8,
                           &local_114,&local_b0,&local_124,&local_128);
        puVar1 = (uint *)(*(long *)(local_108 + 0x28) + 0x20);
        *puVar1 = *puVar1 & 0xfffffbff;
        if (1 < iVar5 + 1U) {
          if (iVar5 != -4) {
            FUN_ffffffff80a01050();
            FUN_ffffffff80a00fa0(0xffffffff8059e6f4,(long)iVar5);
            uVar12 = 0x40;
LAB_ffffffff8059e719:
            FUN_ffffffff80ec8050(uVar12,"Bad value (%d) is returned",iVar5);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
LAB_ffffffff8059e7f3:
          FUN_ffffffff80e798b0(*(undefined8 *)(local_108 + 0x28),0,0);
          if (local_100 != 0) {
            FUN_ffffffff80e798b0(local_100 + 0x28,0,0);
          }
LAB_ffffffff8059e820:
          FUN_ffffffff80e798b0(DAT_ffffffff8277e218,0,0);
LAB_ffffffff8059e830:
          FUN_ffffffff80817330(param_2,0x8004,0);
        }
        goto LAB_ffffffff8059e841;
      }
      local_140 = FUN_ffffffff8059ec40(local_108,local_148,&local_f4,&local_b0,local_e0);
      if ((int)local_140 == 0) {
        local_80 = 1;
        local_88 = param_3[1] + 0x154;
        iStack_7c = param_2;
        local_e4 = FUN_ffffffff8059f0b0
                             (local_108,&local_88,*param_3,param_3[1],&local_110,&local_b0);
        lVar2 = local_108;
        uVar8 = 0xffffffff;
        if (local_e4 == 0) {
          lVar6 = FUN_ffffffff80d917c0();
          plVar15 = (long *)local_110;
          if (lVar6 == 0) {
            local_e4 = 0x23;
            FUN_ffffffff80a01050();
            FUN_ffffffff80a01710(0xffffffff8059eb95,"syscallConnectWithWaitServer",&local_58);
            FUN_ffffffff80ec8050
                      (0x30,"%s(%s), can not allocate Event.","syscallConnectWithWaitServer",
                       &local_58);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
          *(undefined4 *)(lVar6 + 0x10) = 0x40;
          *(int *)(lVar6 + 0x18) = param_2;
          *(undefined4 *)(lVar6 + 0x1c) = *(undefined4 *)(lVar2 + 0x20);
          *(undefined4 *)(local_110 + 0x10) = *(undefined4 *)(lVar6 + 0x14);
          local_120 = lVar6;
          FUN_ffffffff80e78f30(DAT_ffffffff8277e218,0,0,0);
          local_e4 = FUN_ffffffff8059f430(&local_58,&local_100);
          if (local_e4 == 0 || lVar7 == 0) {
            uVar8 = 0xffffffff;
            if (local_e4 == 0) {
              uVar8 = *(uint *)(local_100 + 8);
              *(uint *)((long)plVar15 + 0x48) = uVar8;
              FUN_ffffffff80e78f30(local_100 + 0x28,0,0,0);
            }
LAB_ffffffff8059e74a:
            FUN_ffffffff80e78f30(*(undefined8 *)(local_108 + 0x28),0,0,0);
            lVar7 = *(long *)(local_108 + 0x28);
            uVar10 = *(uint *)(lVar7 + 0x20);
            if ((uVar10 & 0x1000400) == 0x1000000) {
              if (*(long *)(lVar7 + 0x460) != 0) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a00fa0(0xffffffff8059ebd2,"syscallConnectWithWaitServer");
                pcVar11 = "%s, Session.pSessionObject != NULL";
                uVar12 = 0x34;
                goto LAB_ffffffff8059eb06;
              }
              if (local_100 != 0) {
                local_e4 = FUN_ffffffff8059f4a0(local_100,local_108,param_3[1],&local_b0);
                if (local_e4 != 0) {
                  local_114 = 1;
                  goto LAB_ffffffff8059e7f3;
                }
                lVar7 = *(long *)(local_108 + 0x28);
                uVar10 = *(uint *)(lVar7 + 0x20);
              }
              *(uint *)(lVar7 + 0x20) = uVar10 & 0xffffff | 0x2000000;
              puVar1 = (uint *)(*(long *)(local_108 + 0x28) + 0x20);
              *puVar1 = *puVar1 | 0x400;
              iVar5 = FUN_ffffffff8059f670(param_2,local_108,&local_58);
              if (iVar5 != 0) {
                FUN_ffffffff80a01050();
                FUN_ffffffff80a01710(0xffffffff8059ebfe,"syscallConnectWithWaitServer",(long)iVar5);
                pcVar11 = "%s, %d old ConnectRequest found.";
                uVar12 = 0x38;
LAB_ffffffff8059eb5a:
                FUN_ffffffff80ec8050(uVar12,pcVar11,"syscallConnectWithWaitServer",iVar5);
                    /* WARNING: Does not return */
                pcVar3 = (code *)invalidInstructionException();
                (*pcVar3)();
              }
              FUN_ffffffff8059f710(plVar15);
              iVar5 = local_f4;
              goto LAB_ffffffff8059e434;
            }
            local_a0 = 0;
            local_b0 = local_b0 | 7;
            local_114 = 1;
            local_e4 = 0x10;
            local_a8 = (ulong)uVar10;
            goto LAB_ffffffff8059e7f3;
          }
          uVar8 = 0xffffffff;
          if (local_f0 != 0) goto LAB_ffffffff8059e74a;
          local_a0 = 0;
          local_b0 = local_b0 | 6;
          local_114 = 1;
          local_a8 = 0;
          goto LAB_ffffffff8059e820;
        }
        goto LAB_ffffffff8059e830;
      }
      uVar8 = 0xffffffff;
    }
    else {
      local_a0 = 0xa002031f;
      local_b0 = CONCAT44(local_b0._4_4_,0x4000004);
      local_a8 = 0;
      uVar8 = 0xffffffff;
LAB_ffffffff8059e841:
      uVar14 = local_e8;
      lVar2 = local_110;
      iVar5 = local_114;
      lVar7 = local_120;
      uVar10 = local_e4;
      if (local_e4 == 0) {
        if (local_128 == 0) {
          local_98 = *(int *)(local_110 + 100);
        }
        else {
          local_98 = local_124;
        }
        lVar6 = param_3[2];
        FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
        uVar10 = copyout(&local_98,lVar6,4);
        if (uVar10 == 0) {
          *param_4 = uVar14;
        }
        else {
          local_a8 = param_3[2];
          local_a0 = 0xa002031f;
          local_b0 = local_b0 | 0x10;
        }
      }
      local_140 = (ulong)uVar10;
      if (lVar7 != 0) {
        FUN_ffffffff80d917a0(lVar7);
      }
      if (iVar5 != 0) {
        lVar7 = *(long *)(lVar2 + 0x70);
        if (lVar7 != 0) {
          uVar12 = FUN_ffffffff805a7cc0(lVar7);
          FUN_ffffffff805a7b90(lVar7,uVar12);
          FUN_ffffffff805a7920(*(undefined8 *)(lVar2 + 0x70));
          uma_zfree(DAT_ffffffff8277e230,*(undefined8 *)(lVar2 + 0x70),0);
          *(undefined8 *)(lVar2 + 0x70) = 0;
        }
        uma_zfree(DAT_ffffffff8277e228,lVar2,0);
      }
    }
    lVar7 = param_3[3];
    if (lVar7 != 0) {
      iVar5 = 0;
      if ((int)local_140 != 0x23) {
        FUN_ffffffff80cf7160(&local_98);
        lVar7 = param_3[3];
        uVar9 = local_90 / 1000 + CONCAT44(uStack_94,local_98) * 1000000;
        iVar5 = 0;
        if (uVar9 < local_148) {
          iVar5 = (int)local_148 - (int)uVar9;
        }
      }
      local_98 = iVar5;
      FUN_ffffffff80e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar10 = copyout(&local_98,lVar7,4);
      if (uVar10 != 0) {
        local_a8 = param_3[3];
        local_140 = (ulong)uVar10;
        local_a0 = 0xa002031f;
        local_b0 = local_b0 | 0x11;
      }
    }
    local_e4 = (uint)local_140;
    uVar10 = local_e4 + 0x80020000;
    uVar13 = local_b0 & 0xffffffff;
    if (local_e4 == 0) {
      uVar10 = 0;
    }
    uVar14 = local_ec;
  }
  uVar9 = local_a8;
  FUN_ffffffff80e2b5f0(param_1,0x2705,uVar8,param_2,uVar14,uVar10,uVar13,local_a8,&local_58);
  iVar5 = FUN_ffffffff80d2f940();
  pcVar3 = DAT_ffffffff83e369a0;
  if ((iVar5 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff81cde520,DAT_ffffffff83e369a0);
    }
    (*pcVar3)(8,2,0x2705,CONCAT71(uStack_57,local_58),local_50,local_48,local_40,
              CONCAT44(uVar14,uVar8 & 0xffff | param_2 << 0x10) & 0xffffffffffff,
              (ulong)uVar10 | uVar13 << 0x20,uVar9);
  }
  lVar7 = local_a0;
  if ((local_a0 != 0) &&
     (lVar2 = *in_GS_OFFSET, 0x34fffff < *(uint *)(*(long *)(lVar2 + 8) + 0x5d4))) {
    printf("[IPMIMGR](%d): ",0xc2);
    printf("[0x%08x:%s] _ipmimgrRaiseException(), signo=0x%lx, opt32=0x%08x, opt64=0x%lx\n",
           *(undefined4 *)(lVar2 + 0x9c),lVar2 + 0x294,lVar7,uVar13,uVar9);
    FUN_ffffffff80eccfe0(lVar2,lVar7);
  }
  if ((local_c0 & 1) == 0) {
    if (__stack_chk_guard != local_38) {
      FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
      pcVar3 = (code *)invalidInstructionException();
      (*pcVar3)();
    }
    return local_140;
  }
  FUN_ffffffff80a01050();
  FUN_ffffffff80a00fa0(0xffffffff8059eadf,"syscallConnectWithWaitServer");
  pcVar11 = "%s, BlockTimeInfo is linked.";
  uVar12 = 0x44;
LAB_ffffffff8059eb06:
  FUN_ffffffff80ec8050(uVar12,pcVar11,"syscallConnectWithWaitServer");
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}

