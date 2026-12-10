// ioctl__srtc @ ffffffff807076e0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__srtc(long param_1,long param_2,ulong *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  long lVar6;
  ulong uVar7;
  long lVar8;
  long local_150;
  ulong local_148;
  long local_140;
  undefined8 local_138;
  ulong local_130;
  undefined8 local_128;
  undefined8 local_120;
  undefined8 local_118;
  undefined8 local_110;
  undefined8 local_108;
  undefined8 local_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 local_e8;
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  undefined8 local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_148 = 0;
  if (*(long *)(param_1 + 0xa8) == 0) {
    uVar5 = 0x13;
    goto LAB_ffffffff80707e11;
  }
  uVar5 = 0xfffffffd;
  if (param_2 < 0xc008530d) {
    if (param_2 == 0x40105303) {
      iVar3 = FUN_ffffffff808116e0(*(undefined8 *)(param_5 + 0x140));
      lVar8 = 0xc;
      if (iVar3 == 0) goto LAB_ffffffff80707da8;
      uVar7 = 0;
      lVar6 = DAT_ffffffff837a0010 + 8;
      sx_xlock(lVar6,0,0,0);
      local_140 = -1;
      local_c0 = 0;
      local_c8 = 0;
      local_d0 = 0;
      local_d8 = 0;
      local_e0 = 0;
      local_e8 = 0;
      local_f0 = 0;
      local_f8 = 0;
      local_100 = 0;
      local_108 = 0;
      local_110 = 0;
      local_118 = 0;
      local_120 = 0;
      local_128 = 0;
      local_130 = 0;
      local_138 = 0;
      iVar3 = sceSblServiceSpawn("8002100D",0,0,0,0,1,&local_140);
      if (iVar3 == 0) {
        local_138 = 3;
        iVar4 = sceSblServiceMailbox(local_140,&local_138);
        if (iVar4 == 0 && local_138._4_4_ == 0) {
          uVar7 = local_130 & 0xffffffff;
          iVar3 = 0;
        }
        else {
          iVar3 = local_138._4_4_;
          if (iVar4 != 0) {
            iVar3 = iVar4;
          }
          uVar7 = 0;
        }
      }
      lVar8 = local_140;
      if (local_140 != -1) {
        local_40 = 0;
        local_48 = 0;
        local_50 = 0;
        local_58 = 0;
        local_60 = 0;
        local_68 = 0;
        local_70 = 0;
        local_78 = 0;
        local_80 = 0;
        local_88 = 0;
        local_90 = 0;
        local_98 = 0;
        local_a0 = 0;
        local_a8 = 0;
        local_b0 = 0;
        local_b8 = 0;
        bzero(&local_b8,0x80);
        local_b8 = 0xffff;
        iVar4 = sceSblServiceMailbox(lVar8,&local_b8,&local_b8);
        if (iVar4 == 0) {
          sceSblServiceWaitForExit(lVar8);
        }
        else {
          printf("ERROR: %s(%d) ret %d\n","unload_sm",0x1ff,iVar4);
        }
      }
      lVar8 = 0xc;
      if (iVar3 + 0x36U < 0x37) {
        iVar4 = 0;
        iVar1 = *(int *)(&DAT_ffffffff815f45b8 + (ulong)(iVar3 + 0x36U) * 4);
        sx_xunlock(lVar6,0,0);
        if (iVar3 == 0) {
          lVar8 = 0xc;
          *param_3 = uVar7;
        }
        else {
          lVar8 = 0xc;
          iVar4 = iVar1;
        }
      }
      else {
        sx_xunlock(lVar6,0,0);
        iVar4 = -0x7ff0fafb;
      }
    }
    else {
      if (param_2 != 0x40105305) goto LAB_ffffffff80707e11;
      iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      lVar8 = 0xc;
      if (iVar3 == 0) goto LAB_ffffffff80707da8;
      iVar4 = FUN_ffffffff80706ca0(&local_148);
      if (iVar4 == 0) {
        *param_3 = local_148;
        iVar4 = 0;
      }
      else {
      }
    }
  }
  else {
    if (param_2 == 0xc008530d) {
      iVar3 = FUN_ffffffff808116e0(*(undefined8 *)(param_5 + 0x140));
      lVar8 = 4;
      if (iVar3 != 0) {
        uVar7 = *param_3;
        local_150 = DAT_ffffffff837a0010 + 8;
        sx_xlock(local_150,0,0,0);
        local_140 = -1;
        local_c0 = 0;
        local_c8 = 0;
        local_d0 = 0;
        local_d8 = 0;
        local_e0 = 0;
        local_e8 = 0;
        local_f0 = 0;
        local_f8 = 0;
        local_100 = 0;
        local_108 = 0;
        local_110 = 0;
        local_118 = 0;
        local_120 = 0;
        local_128 = 0;
        local_130 = 0;
        local_138 = 0;
        iVar3 = sceSblServiceSpawn("8002100D",0,0,0,0,1,&local_140);
        if (iVar3 == 0) {
          local_138 = 5;
          local_130 = CONCAT44(local_130._4_4_,(int)uVar7);
          iVar3 = sceSblServiceMailbox(local_140,&local_138);
          if (iVar3 == 0) {
            iVar3 = local_138._4_4_;
          }
        }
        lVar6 = local_140;
        if (local_140 != -1) {
          local_40 = 0;
          local_48 = 0;
          local_50 = 0;
          local_58 = 0;
          local_60 = 0;
          local_68 = 0;
          local_70 = 0;
          local_78 = 0;
          local_80 = 0;
          local_88 = 0;
          local_90 = 0;
          local_98 = 0;
          local_a0 = 0;
          local_a8 = 0;
          local_b0 = 0;
          local_b8 = 0;
          bzero(&local_b8,0x80);
          local_b8 = 0xffff;
          iVar4 = sceSblServiceMailbox(lVar6,&local_b8,&local_b8);
          if (iVar4 == 0) {
            sceSblServiceWaitForExit(lVar6);
          }
          else {
            printf("ERROR: %s(%d) ret %d\n","unload_sm",0x1ff,iVar4);
          }
          lVar8 = 4;
        }
LAB_ffffffff80707ddd:
        iVar4 = -0x7ff0fafb;
        if (iVar3 + 0x36U < 0x37) {
          iVar4 = *(int *)(&DAT_ffffffff815f45b8 + (ulong)(iVar3 + 0x36U) * 4);
        }
        sx_xunlock(local_150,0,0);
        goto LAB_ffffffff80707e0b;
      }
    }
    else {
      if (param_2 != 0xc0105301) goto LAB_ffffffff80707e11;
      iVar3 = FUN_ffffffff808116e0(*(undefined8 *)(param_5 + 0x140));
      lVar8 = 0xc;
      if (iVar3 != 0) {
        uVar7 = *param_3;
        local_150 = DAT_ffffffff837a0010 + 8;
        sx_xlock(local_150,0,0,0);
        local_140 = -1;
        local_c0 = 0;
        local_c8 = 0;
        local_d0 = 0;
        local_d8 = 0;
        local_e0 = 0;
        local_e8 = 0;
        local_f0 = 0;
        local_f8 = 0;
        local_100 = 0;
        local_108 = 0;
        local_110 = 0;
        local_118 = 0;
        local_120 = 0;
        local_128 = 0;
        local_130 = 0;
        local_138 = 0;
        iVar3 = sceSblServiceSpawn("8002100D",0,0,0,0,1,&local_140);
        if (iVar3 == 0) {
          local_138 = 4;
          local_130 = CONCAT44(local_130._4_4_,(int)uVar7);
          iVar3 = sceSblServiceMailbox(local_140,&local_138);
          if (iVar3 == 0) {
            iVar3 = local_138._4_4_;
          }
        }
        lVar6 = local_140;
        if (local_140 != -1) {
          local_40 = 0;
          local_48 = 0;
          local_50 = 0;
          local_58 = 0;
          local_60 = 0;
          local_68 = 0;
          local_70 = 0;
          local_78 = 0;
          local_80 = 0;
          local_88 = 0;
          local_90 = 0;
          local_98 = 0;
          local_a0 = 0;
          local_a8 = 0;
          local_b0 = 0;
          local_b8 = 0;
          bzero(&local_b8,0x80);
          local_b8 = 0xffff;
          iVar4 = sceSblServiceMailbox(lVar6,&local_b8,&local_b8);
          if (iVar4 == 0) {
            sceSblServiceWaitForExit(lVar6);
            lVar8 = 0xc;
          }
          else {
            printf("ERROR: %s(%d) ret %d\n","unload_sm",0x1ff,iVar4);
            lVar8 = 0xc;
          }
        }
        goto LAB_ffffffff80707ddd;
      }
    }
LAB_ffffffff80707da8:
    iVar4 = -0x7ff0faff;
  }
LAB_ffffffff80707e0b:
  uVar5 = 0;
  *(int *)((long)param_3 + lVar8) = iVar4;
LAB_ffffffff80707e11:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar5;
}

