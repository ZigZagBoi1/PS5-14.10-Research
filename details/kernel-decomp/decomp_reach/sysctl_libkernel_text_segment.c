// sysctl_libkernel_text_segment @ ffffffff80555d80  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: sysctl */

ulong sysctl_libkernel_text_segment(void)

{
  long lVar1;
  undefined8 uVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  long in_RCX;
  code *pcVar6;
  long *in_GS_OFFSET;
  int local_164;
  byte local_160;
  undefined7 uStack_15f;
  int local_154;
  long local_128;
  ulong local_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 local_88;
  undefined8 local_70;
  undefined8 local_48;
  undefined8 local_40;
  long local_30;
  
  local_30 = __stack_chk_guard;
  local_48 = 0;
  local_40 = 0;
  local_164 = 0;
  lVar1 = *in_GS_OFFSET;
  iVar3 = ucred_chk_811840(*(undefined8 *)(lVar1 + 0x140));
  if (iVar3 == 1) {
    lVar1 = *(long *)(*in_GS_OFFSET + 8);
    if (*(long *)(lVar1 + 1000) == 0) {
LAB_ffffffff8055604d:
      uVar5 = 0x16;
      goto LAB_ffffffff80556159;
    }
    local_f8 = *(undefined8 *)(lVar1 + 0x5a0);
    local_f0 = *(undefined8 *)(lVar1 + 0x5a8);
    pcVar6 = *(code **)(in_RCX + 0x28);
    if (3 < ((ulong)((long)&LAB_ffffffff80471d58 + -(long)pcVar6) >> 3 | -(long)pcVar6 << 0x3d)) {
      acl_free(&DAT_ffffffff81cdcf50,pcVar6);
    }
LAB_ffffffff80555e2b:
    uVar5 = (*pcVar6)(in_RCX,&local_f8,0x10);
  }
  else {
    iVar3 = ucred_caps0_bit62(*(undefined8 *)(lVar1 + 0x140));
    if (iVar3 == 1) {
      uVar4 = FUN_ffffffff80813540();
      if (uVar4 == 1) {
        local_164 = 0;
        uVar4 = FUN_ffffffff80d0f0a0(0x7802be00,&local_164);
        if ((uVar4 == 0) && (local_164 != 0)) {
          lVar1 = *(long *)(*in_GS_OFFSET + 8);
          if (*(long *)(lVar1 + 1000) == 0) goto LAB_ffffffff8055604d;
          local_f8 = *(undefined8 *)(lVar1 + 0x5a0);
          local_f0 = *(undefined8 *)(lVar1 + 0x5a8);
          pcVar6 = *(code **)(in_RCX + 0x28);
          if (3 < ((ulong)((long)&LAB_ffffffff80471d58 + -(long)pcVar6) >> 3 | -(long)pcVar6 << 0x3d
                  )) {
            acl_free(&DAT_ffffffff81cdcf50,pcVar6);
          }
          goto LAB_ffffffff80555e2b;
        }
      }
    }
    else {
      iVar3 = FUN_ffffffff80811960(*(undefined8 *)(lVar1 + 0x140));
      if (iVar3 == 1) {
        iVar3 = FUN_ffffffff80cf4b80();
        uVar4 = 3;
        if ((iVar3 == 1) && (uVar4 = FUN_ffffffff80813540(), uVar4 == 1)) {
          local_164 = 0;
          uVar4 = FUN_ffffffff80d0f0a0(0x7802be00,&local_164);
          if ((uVar4 == 0) && (local_164 != 0)) {
LAB_ffffffff80555f9d:
            uVar5 = FUN_ffffffff80556230(in_RCX);
            goto LAB_ffffffff80556159;
          }
        }
      }
      else {
        iVar3 = FUN_ffffffff80813540();
        if ((iVar3 == 1) && (iVar3 = FUN_ffffffff80cf4b80(), iVar3 == 1)) {
          local_164 = 0;
          iVar3 = FUN_ffffffff80d0f0a0(0x7802b700,&local_164);
          if ((iVar3 == 0) && (local_164 != 0)) goto LAB_ffffffff80555f9d;
        }
        iVar3 = FUN_ffffffff80cf4b80();
        if ((iVar3 == 1) || (iVar3 = FUN_ffffffff80cf4bc0(), iVar3 == 1)) {
          local_164 = 0;
          iVar3 = FUN_ffffffff80d0f0a0(0x7802bf00,&local_164);
          if ((iVar3 == 0) && (local_164 != 0)) {
            lVar1 = *(long *)(*in_GS_OFFSET + 8);
            if (*(long *)(lVar1 + 1000) == 0) goto LAB_ffffffff8055604d;
            local_f8 = *(undefined8 *)(lVar1 + 0x5a0);
            local_f0 = *(undefined8 *)(lVar1 + 0x5a8);
            pcVar6 = *(code **)(in_RCX + 0x28);
            if (3 < ((ulong)((long)&LAB_ffffffff80471d58 + -(long)pcVar6) >> 3 |
                    -(long)pcVar6 << 0x3d)) {
              acl_free(&DAT_ffffffff81cdcf50,pcVar6);
            }
            goto LAB_ffffffff80555e2b;
          }
        }
        uVar2 = *(undefined8 *)(lVar1 + 8);
        bzero(&local_f8,0xa8);
        uVar4 = FUN_ffffffff805554c0(uVar2,&local_160);
        lVar1 = local_128;
        if ((uVar4 == 0) &&
           (uVar4 = 8, (local_128 != 0 && local_154 != 0) && 0x3f < CONCAT71(uStack_15f,local_160)))
        {
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          uVar4 = copyin_460eb0(lVar1,&local_100,8);
          if ((uVar4 == 0) && (uVar4 = 0x16, local_100 < 0xa9)) {
            copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
            uVar4 = copyin_460eb0(local_128,&local_f8,local_100);
            if (uVar4 == 0) {
              if ((uint)local_f0 < 9) {
                uVar4 = 0;
              }
              else {
                uVar4 = 0;
                if (((local_f0._4_4_ == 1) &&
                    (uVar4 = FUN_ffffffff80554510(local_88,&local_160), uVar4 == 0)) &&
                   (uVar4 = 0, (local_160 & 8) != 0)) goto LAB_ffffffff80555f9d;
              }
              if (((0xb < (uint)local_f0) && (local_f0._4_4_ == 1)) &&
                 ((uVar4 = FUN_ffffffff80554510(local_70,&local_160), uVar4 == 0 &&
                  (uVar4 = 0, (local_160 & 8) != 0)))) goto LAB_ffffffff80555f9d;
            }
          }
        }
      }
    }
    pcVar6 = *(code **)(in_RCX + 0x28);
    uVar5 = (ulong)uVar4;
    if (3 < ((ulong)((long)&LAB_ffffffff80471d58 + -(long)pcVar6) >> 3 | -(long)pcVar6 << 0x3d)) {
      acl_free(&DAT_ffffffff81cdcf10,pcVar6);
    }
    (*pcVar6)(in_RCX,&local_48,0x10);
  }
LAB_ffffffff80556159:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return uVar5;
}

