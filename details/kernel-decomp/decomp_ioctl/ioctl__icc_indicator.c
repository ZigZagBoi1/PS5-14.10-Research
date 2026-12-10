// ioctl__icc_indicator @ ffffffff8064e1c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__icc_indicator(undefined8 param_1,long param_2,uint *param_3)

{
  ushort uVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  uint uVar5;
  ulong uVar6;
  ulong uVar7;
  ushort *puVar8;
  undefined8 uVar9;
  byte bVar10;
  undefined8 uVar11;
  char cVar12;
  long *in_GS_OFFSET;
  undefined8 uVar13;
  byte local_1011;
  ushort local_1010 [1016];
  undefined8 local_820;
  undefined2 local_818;
  undefined1 local_814 [4];
  undefined1 local_810;
  undefined1 local_80f;
  undefined2 local_80e;
  short local_808;
  undefined1 local_804 [2004];
  long local_30;
  
  local_30 = __stack_chk_guard;
  uVar6 = 0x19;
  if (param_2 < 0x40829505) {
    if (param_2 < 0x4001950d) {
      switch(param_2) {
      case 0x20009506:
      case 0x20009508:
        FUN_ffffffff808789f0();
        lVar2 = __stack_chk_guard;
        if (__stack_chk_guard != local_30) break;
        local_820 = 0xffffffff8064df31;
        iVar4 = FUN_ffffffff808e64a0();
        if (iVar4 == 0) {
          local_820 = 0xffffffff8064df9d;
          FUN_ffffffff806a4090(&local_810,0,0x7f0);
          uVar7 = (ulong)DAT_ffffffff8373b102;
          uVar6 = 0x16;
          if (2 < uVar7) goto LAB_ffffffff8064e000;
          local_80f = 9;
          local_80e = 0x20;
          uVar9 = *(undefined8 *)(&DAT_ffffffff8174f448 + uVar7 * 8);
          local_820 = 0xffffffff8064dfe7;
          memcpy(local_804,&DAT_ffffffff8174f43c + *(int *)(&DAT_ffffffff8174f43c + uVar7 * 4),uVar9
                );
          local_808 = (short)uVar9 + 0xc;
        }
        else {
          local_820 = 0xffffffff8064df48;
          FUN_ffffffff806a4090(&local_810,0,0x7f0);
          uVar6 = 0x16;
          if (2 < (ulong)DAT_ffffffff8373b102) goto LAB_ffffffff8064e000;
          local_80f = 9;
          local_80e = 0x20;
          local_820 = 0xffffffff8064df8d;
          memcpy(local_804,
                 &DAT_ffffffff8174f460 +
                 *(int *)(&DAT_ffffffff8174f460 + (ulong)DAT_ffffffff8373b102 * 4),0x19);
          local_808 = 0x25;
        }
        local_820 = 0xffffffff8064e000;
        uVar6 = FUN_ffffffff80c52440(&local_810,&local_810);
LAB_ffffffff8064e000:
        if (__stack_chk_guard != lVar2) {
          local_820 = 0xffffffff8064e01a;
          __stack_chk_fail();
                    /* WARNING: Does not return */
          pcVar3 = (code *)invalidInstructionException();
          (*pcVar3)();
        }
        return uVar6;
      case 0x20009507:
        FUN_ffffffff80878b10();
        if (__stack_chk_guard == local_30) {
          uVar6 = FUN_ffffffff8064eae0();
          return uVar6;
        }
        break;
      case 0x20009509:
        uVar6 = FUN_ffffffff8064ebb0();
        return uVar6;
      case 0x2000950a:
        FUN_ffffffff80878b10();
        if (__stack_chk_guard == local_30) {
          uVar6 = FUN_ffffffff8064ebc0();
          return uVar6;
        }
        break;
      default:
        goto switchD_ffffffff8064e21a_default;
      }
      goto LAB_ffffffff8064e76d;
    }
    if (param_2 == 0x4001950d) {
      uVar9 = 8;
    }
    else {
      if (param_2 != 0x4001950f) {
        if (param_2 == 0x40019512) {
          lVar2 = *(long *)(*in_GS_OFFSET + 8);
          printf("ICC:%s<%d:%d> calls get_dynamic_led_dim_setting()\n",lVar2 + 0x5e4,
                 *(undefined4 *)(lVar2 + 0xbc),*(undefined4 *)(*in_GS_OFFSET + 0x9c));
          *(char *)param_3 = '\0';
          uVar6 = 0x2d;
          if (0x107 < DAT_ffffffff8373b100) {
            uVar9 = 0x24;
            goto LAB_ffffffff8064e60f;
          }
        }
        goto switchD_ffffffff8064e21a_default;
      }
      uVar9 = 10;
    }
LAB_ffffffff8064e60f:
    uVar13 = 1;
    puVar8 = (ushort *)0x0;
    uVar11 = 0;
    goto LAB_ffffffff8064e6c3;
  }
  if (0x8002950a < param_2) {
    if (param_2 == 0x8002950b) {
      uVar1 = (ushort)*param_3;
      lVar2 = *(long *)(*in_GS_OFFSET + 8);
      cVar12 = (char)*param_3;
      printf("ICC:%s<%d:%d> calls set_priority_buzzer(%d,%d)\n",lVar2 + 0x5e4,
             *(undefined4 *)(lVar2 + 0xbc),*(undefined4 *)(*in_GS_OFFSET + 0x9c),uVar1 & 0xff,
             uVar1 >> 8);
      uVar6 = 0x2d;
      if (cVar12 != '\x06' || 0x105 < DAT_ffffffff8373b100) {
        if (((DAT_ffffffff8373b100 < 0x104) || (iVar4 = FUN_ffffffff808e6b50(), iVar4 == 0x110200))
           || (iVar4 == 0x110100)) {
          local_1010[0] = CONCAT11(local_1010[0]._1_1_,cVar12);
          goto LAB_ffffffff8064e69d;
        }
        FUN_ffffffff80c53d60(&local_820,9,5,0,0,0,0);
        local_1010[0] = uVar1;
        uVar5 = FUN_ffffffff80c53d60(&local_820,9,4,local_1010,2,0,0);
        uVar6 = (ulong)uVar5;
        FUN_ffffffff80c53d60(&local_820,9,6,0,0,0,0);
      }
    }
    else {
      if (param_2 == 0x80049510) {
        uVar5 = *param_3;
        uVar6 = FUN_ffffffff8064dd40(uVar5 & 0xff,uVar5 >> 8 & 0xff,uVar5 >> 0x10 & 0xff);
        return uVar6;
      }
      if (param_2 == 0x80829504) {
        uVar6 = FUN_ffffffff8064e780(param_3);
        return uVar6;
      }
    }
    goto switchD_ffffffff8064e21a_default;
  }
  switch(param_2) {
  case 0x80019501:
    cVar12 = (char)*param_3;
    lVar2 = *(long *)(*in_GS_OFFSET + 8);
    printf("ICC:%s<%d:%d> calls set_buzzer(%d)\n",lVar2 + 0x5e4,*(undefined4 *)(lVar2 + 0xbc),
           *(undefined4 *)(*in_GS_OFFSET + 0x9c),cVar12);
    if ((cVar12 == '\x06') && (uVar6 = 0x2d, DAT_ffffffff8373b100 < 0x106)) break;
    local_1010[0] = CONCAT11(local_1010[0]._1_1_,cVar12);
LAB_ffffffff8064e69d:
    uVar9 = 0;
    goto LAB_ffffffff8064e6b8;
  case 0x80019502:
  case 0x80019503:
  case 0x80019504:
  case 0x80019505:
  case 0x80019506:
  case 0x80019507:
  case 0x80019508:
  case 0x80019509:
  case 0x8001950a:
  case 0x8001950b:
  case 0x8001950d:
  case 0x8001950f:
  case 0x80019510:
    break;
  case 0x8001950c:
    cVar12 = (char)*param_3;
    uVar9 = 7;
    goto LAB_ffffffff8064e52d;
  case 0x8001950e:
    cVar12 = (char)*param_3;
    uVar9 = 9;
LAB_ffffffff8064e52d:
    local_1010[0] = CONCAT11(local_1010[0]._1_1_,cVar12);
LAB_ffffffff8064e6b8:
    uVar11 = 1;
    puVar8 = local_1010;
    uVar13 = 0;
    param_3 = (uint *)0x0;
LAB_ffffffff8064e6c3:
    uVar6 = FUN_ffffffff80c53d60(&local_820,9,uVar9,puVar8,uVar11,param_3,uVar13);
    break;
  case 0x80019511:
    bVar10 = (byte)*param_3;
    lVar2 = *(long *)(*in_GS_OFFSET + 8);
    printf("ICC:%s<%d:%d> calls set_dynamic_led_dim_setting(%d)\n",lVar2 + 0x5e4,
           *(undefined4 *)(lVar2 + 0xbc),*(undefined4 *)(*in_GS_OFFSET + 0x9c),bVar10);
    uVar6 = 0x2d;
    if ((0x107 < DAT_ffffffff8373b100) &&
       (local_1011 = bVar10, uVar6 = FUN_ffffffff80c53d60(local_1010,9,0x23,&local_1011,1,0,0),
       (int)uVar6 == 0)) {
      if (bVar10 == 0xff) {
        bVar10 = 0;
      }
      DAT_ffffffff8373b102 = bVar10;
      FUN_ffffffff806a4090(&local_820,0,0x7f0);
      uVar9 = local_820;
      uVar6 = 0x16;
      if (bVar10 < 3) {
        local_820._4_4_ = SUB84(uVar9,4);
        local_820._0_4_ = CONCAT22(0x20,CONCAT11(9,(undefined1)local_820));
        memcpy(local_814,&DAT_ffffffff8174f46c + *(int *)(&DAT_ffffffff8174f46c + (ulong)bVar10 * 4)
               ,0x19);
        local_818 = 0x25;
        uVar6 = FUN_ffffffff80c52440(&local_820,&local_820);
      }
    }
    break;
  default:
    if (param_2 == 0x40829505) {
      uVar6 = icc_indicator_get_dynamic_led(param_3);
      return uVar6;
    }
  }
switchD_ffffffff8064e21a_default:
  if (__stack_chk_guard == local_30) {
    return uVar6;
  }
LAB_ffffffff8064e76d:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}

