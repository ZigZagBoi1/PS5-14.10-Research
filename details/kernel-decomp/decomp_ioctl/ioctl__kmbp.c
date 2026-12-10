// ioctl__kmbp @ ffffffff805e6720  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__kmbp(undefined8 param_1,long param_2,long param_3)

{
  uint uVar1;
  code *pcVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  undefined8 uVar12;
  long lVar13;
  uint uVar14;
  undefined8 *in_GS_OFFSET;
  undefined1 local_c8 [32];
  undefined8 local_a8;
  undefined4 local_a0;
  uint uStack_9c;
  uint local_98;
  uint uStack_94;
  uint local_90;
  uint uStack_8c;
  uint local_88;
  uint uStack_84;
  uint local_80;
  uint uStack_7c;
  uint local_78;
  uint uStack_74;
  uint local_70;
  uint uStack_6c;
  uint local_68;
  uint uStack_64;
  uint local_60;
  undefined4 uStack_5c;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (param_2 == 0xc0186b0b) {
    iVar11 = FUN_ffffffff80d2f990();
    if (iVar11 == 0) {
LAB_ffffffff805e6ca0:
      uVar12 = 0x2d;
      goto LAB_ffffffff805e6ca5;
    }
    uVar12 = *(undefined8 *)(param_3 + 0x10);
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    uVar12 = copyin(uVar12,local_c8,0x20);
    if ((int)uVar12 != 0) goto LAB_ffffffff805e6ca5;
    uVar1 = *(uint *)(param_3 + 8);
    uVar12 = 0x16;
    if (uVar1 - 0x100 < 0xffffff01) goto LAB_ffffffff805e6ca5;
    lVar13 = (ulong)uVar1 * 0x40;
    mtx_lock_flags(&DAT_ffffffff82ee3cd8 + lVar13,0,0,0);
    memcpy(&DAT_ffffffff82ee3ca0 + lVar13,local_c8,0x20);
    mtx_unlock_flags(&DAT_ffffffff82ee3cd8 + lVar13,0,0,0);
    uVar14 = uVar1 - 1;
    iVar11 = FUN_ffffffff805df470(1,uVar14);
    if (iVar11 != 0) {
      printf("%s: sceSblKmsClearKeyId failed: %#x, slot(%d)","a53ioc_set_key2",iVar11,uVar14);
    }
    iVar11 = FUN_ffffffff805df470(1,(short)uVar1);
    if (iVar11 != 0) {
      printf("%s: sceSblKmsClearKeyId failed: %#x, slot2(%d)","a53ioc_set_key2",iVar11,uVar1);
    }
    uStack_9c = 0;
    local_40 = 0;
    local_48 = 0;
    local_50 = 0;
    local_58 = 0;
    local_60 = 0;
    uStack_5c = 0;
    local_68 = 0;
    uStack_64 = 0;
    local_70 = 0;
    uStack_6c = 0;
    local_78 = 0;
    uStack_74 = 0;
    local_80 = 0;
    uStack_7c = 0;
    local_88 = 0;
    uStack_84 = 0;
    local_90 = 0;
    uStack_8c = 0;
    local_98 = 0;
    uStack_94 = 0;
    local_a8 = 0x103df0001;
    local_a0 = 0x20;
    mtx_lock_flags(lVar13 + -0x7d11c368,0,0,0);
    memcpy(&uStack_9c,lVar13 + -0x7d11c3a0,0x20);
    mtx_unlock_flags(lVar13 + -0x7d11c368,0,0,0);
    memcpy(&uStack_7c,local_c8,0x20);
    uVar10 = local_70;
    uVar9 = uStack_74;
    uVar8 = local_78;
    uVar7 = uStack_7c;
    uVar6 = local_90;
    uVar5 = uStack_94;
    uVar4 = local_98;
    uVar3 = uStack_9c;
    uStack_9c = local_80 >> 0x18 | local_80 >> 8 & 0xff00 | (local_80 & 0xff00) << 8 |
                local_80 << 0x18;
    local_98 = uStack_84 >> 0x18 | uStack_84 >> 8 & 0xff00 |
               (uint)((((ulong)uStack_84 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(local_80,uStack_84) << 0x38) >> 0x20);
    lVar13 = CONCAT44(local_90,uStack_94);
    uStack_84 = uVar4 >> 0x18 | uVar4 >> 8 & 0xff00 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
    local_80 = uVar3 >> 0x18 | uVar3 >> 8 & 0xff00 |
               (uint)((((ulong)uVar3 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(uVar4,uVar3) << 0x38) >> 0x20);
    uStack_94 = local_88 >> 0x18 | local_88 >> 8 & 0xff00 | (local_88 & 0xff00) << 8 |
                local_88 << 0x18;
    local_90 = uStack_8c >> 0x18 | uStack_8c >> 8 & 0xff00 |
               (uint)((((ulong)uStack_8c & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(local_88,uStack_8c) << 0x38) >> 0x20);
    uStack_8c = uVar6 >> 0x18 | uVar6 >> 8 & 0xff00 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
    local_88 = uVar5 >> 0x18 | uVar5 >> 8 & 0xff00 |
               (uint)((((ulong)uVar5 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(lVar13 << 0x38) >> 0x20);
    uStack_7c = local_60 >> 0x18 | local_60 >> 8 & 0xff00 | (local_60 & 0xff00) << 8 |
                local_60 << 0x18;
    local_78 = uStack_64 >> 0x18 | uStack_64 >> 8 & 0xff00 |
               (uint)((((ulong)uStack_64 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(local_60,uStack_64) << 0x38) >> 0x20);
    uStack_64 = uVar8 >> 0x18 | uVar8 >> 8 & 0xff00 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
    local_60 = uVar7 >> 0x18 | uVar7 >> 8 & 0xff00 |
               (uint)((((ulong)uVar7 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(uVar8,uVar7) << 0x38) >> 0x20);
    uStack_74 = local_68 >> 0x18 | local_68 >> 8 & 0xff00 | (local_68 & 0xff00) << 8 |
                local_68 << 0x18;
    local_70 = uStack_6c >> 0x18 | uStack_6c >> 8 & 0xff00 |
               (uint)((((ulong)uStack_6c & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(local_68,uStack_6c) << 0x38) >> 0x20);
    uStack_6c = uVar10 >> 0x18 | uVar10 >> 8 & 0xff00 | (uVar10 & 0xff00) << 8 | uVar10 << 0x18;
    local_68 = uVar9 >> 0x18 | uVar9 >> 8 & 0xff00 |
               (uint)((((ulong)uVar9 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(uVar10,uVar9) << 0x38) >> 0x20);
    iVar11 = FUN_ffffffff805df460(1,uVar14 & 0xffff,&local_a8);
    if (iVar11 != 0) {
      printf("%s: sceSblKmsSetKeyId failed: %#x, slot(%d,%d)","a53ioc_set_key2",iVar11,uVar14,uVar1)
      ;
    }
  }
  else if (param_2 == 0xc0186b0a) {
    iVar11 = FUN_ffffffff80d2f990();
    if (iVar11 == 0) goto LAB_ffffffff805e6ca0;
    uVar12 = *(undefined8 *)(param_3 + 0x10);
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    uVar12 = copyin(uVar12,local_c8,0x20);
    if ((int)uVar12 != 0) goto LAB_ffffffff805e6ca5;
    uVar1 = *(uint *)(param_3 + 8);
    uVar12 = 0x16;
    if (0xff < (ulong)uVar1) goto LAB_ffffffff805e6ca5;
    lVar13 = (ulong)uVar1 * 0x40;
    mtx_lock_flags(&DAT_ffffffff82ee3cd8 + lVar13,0,0,0);
    memcpy(&DAT_ffffffff82ee3ca0 + lVar13,local_c8,0x20);
    mtx_unlock_flags(&DAT_ffffffff82ee3cd8 + lVar13,0,0,0);
    iVar11 = FUN_ffffffff805df470(1,(short)uVar1);
    if (iVar11 != 0) {
      printf("%s: sceSblKmsClearKeyId failed: %#x, slot(%d)","a53ioc_set_hkey",iVar11,uVar1);
    }
    uStack_9c = 0;
    local_40 = 0;
    local_48 = 0;
    local_50 = 0;
    local_58 = 0;
    local_60 = 0;
    uStack_5c = 0;
    local_68 = 0;
    uStack_64 = 0;
    local_70 = 0;
    uStack_6c = 0;
    local_78 = 0;
    uStack_74 = 0;
    local_80 = 0;
    uStack_7c = 0;
    local_88 = 0;
    uStack_84 = 0;
    local_90 = 0;
    uStack_8c = 0;
    local_98 = 0;
    uStack_94 = 0;
    local_a8 = 0x103e00001;
    local_a0 = 0x20;
    memcpy(&uStack_9c,local_c8,0x20);
    uVar5 = local_90;
    uVar4 = uStack_94;
    uVar3 = local_98;
    uVar14 = uStack_9c;
    uStack_9c = local_80 >> 0x18 | local_80 >> 8 & 0xff00 | (local_80 & 0xff00) << 8 |
                local_80 << 0x18;
    local_98 = uStack_84 >> 0x18 | uStack_84 >> 8 & 0xff00 |
               (uint)((((ulong)uStack_84 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(local_80,uStack_84) << 0x38) >> 0x20);
    lVar13 = CONCAT44(local_90,uStack_94);
    uStack_84 = uVar3 >> 0x18 | uVar3 >> 8 & 0xff00 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18;
    local_80 = uVar14 >> 0x18 | uVar14 >> 8 & 0xff00 |
               (uint)((((ulong)uVar14 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(uVar3,uVar14) << 0x38) >> 0x20);
    uStack_94 = local_88 >> 0x18 | local_88 >> 8 & 0xff00 | (local_88 & 0xff00) << 8 |
                local_88 << 0x18;
    local_90 = uStack_8c >> 0x18 | uStack_8c >> 8 & 0xff00 |
               (uint)((((ulong)uStack_8c & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(CONCAT44(local_88,uStack_8c) << 0x38) >> 0x20);
    uStack_8c = uVar5 >> 0x18 | uVar5 >> 8 & 0xff00 | (uVar5 & 0xff00) << 8 | uVar5 << 0x18;
    local_88 = uVar4 >> 0x18 | uVar4 >> 8 & 0xff00 |
               (uint)((((ulong)uVar4 & 0xff00) << 0x28) >> 0x20) |
               (uint)((ulong)(lVar13 << 0x38) >> 0x20);
    iVar11 = FUN_ffffffff805df460(1,uVar1 & 0xffff,&local_a8);
    if (iVar11 != 0) {
      printf("%s: sceSblKmsSetKeyId failed: %#x, slot(%d)","a53ioc_set_hkey",iVar11,uVar1);
    }
  }
  else {
    uVar12 = 0x19;
    if (param_2 != 0xc0186b07) goto LAB_ffffffff805e6ca5;
    iVar11 = FUN_ffffffff80d2f990();
    if (iVar11 == 0) goto LAB_ffffffff805e6ca0;
    uVar12 = *(undefined8 *)(param_3 + 0x10);
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    uVar12 = copyin(uVar12,&local_a8,0x20);
    if ((int)uVar12 != 0) goto LAB_ffffffff805e6ca5;
    uVar12 = 0x16;
    if (0xff < (ulong)*(uint *)(param_3 + 8)) goto LAB_ffffffff805e6ca5;
    lVar13 = (ulong)*(uint *)(param_3 + 8) * 0x40;
    mtx_lock_flags(&DAT_ffffffff82ee3cd8 + lVar13,0,0,0);
    memcpy(&DAT_ffffffff82ee3ca0 + lVar13,&local_a8,0x20);
    mtx_unlock_flags(&DAT_ffffffff82ee3cd8 + lVar13,0,0,0);
  }
  uVar12 = 0;
LAB_ffffffff805e6ca5:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar12;
}

