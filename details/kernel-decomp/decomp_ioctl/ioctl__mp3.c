// ioctl__mp3 @ ffffffff80c286c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__mp3(undefined8 param_1,long param_2,undefined4 *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  undefined8 uVar5;
  char *pcVar6;
  undefined4 local_3c;
  int local_38;
  undefined4 local_34;
  long local_30;
  
  local_30 = __stack_chk_guard;
  if (DAT_ffffffff83e2f020 != '\x01') goto LAB_ffffffff80c289f3;
  iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar2 != 0) goto LAB_ffffffff80c28704;
  lVar4 = FUN_ffffffff80c0d550(*(undefined8 *)(param_5 + 8));
  if (lVar4 == 0) {
    pcVar6 = "failed to get application management structure\n";
LAB_ffffffff80c288e0:
    printf(pcVar6);
    uVar5 = 1;
  }
  else {
    uVar3 = FUN_ffffffff80c0d580(lVar4);
    uVar5 = 1;
    if (uVar3 != 0x10300) {
      if ((uVar3 & 0xf000) == 0) {
        if ((uVar3 != 0x2000100) && ((uVar3 & 0xffff0000) != 0x10000)) goto LAB_ffffffff80c288d9;
      }
      else if (uVar3 != 0x2000100) {
LAB_ffffffff80c288d9:
        pcVar6 = "unexpected application category type\n";
        goto LAB_ffffffff80c288e0;
      }
LAB_ffffffff80c28704:
      if (param_2 == 0x400cb400) {
        local_3c = 1;
        iVar2 = FUN_ffffffff80d2f990();
        local_38 = (uint)(iVar2 != 0) * 2 + 1;
        local_34 = 1;
        memcpy(param_3,&local_3c,0xc);
        uVar5 = 0;
      }
      else {
        if (DAT_ffffffff83e2eff8 == '\x01') {
          uVar5 = 0;
          if (param_2 < 0xc010b403) {
            if (param_2 < 0xc004b40e) {
              if (param_2 - 0x4010b406U < 2) goto LAB_ffffffff80c289f8;
              if (param_2 == 0x8008b40b) {
                if (__stack_chk_guard == local_30) {
                  uVar5 = tee_stop_ta_debug(param_3);
                  return uVar5;
                }
                goto LAB_ffffffff80c28a72;
              }
              if (param_2 == 0xc004b405) {
                if (__stack_chk_guard == local_30) {
                  uVar5 = FUN_ffffffff80c29a30(param_3);
                  return uVar5;
                }
                goto LAB_ffffffff80c28a72;
              }
            }
            else if (param_2 < 0xc008b404) {
              if (param_2 == 0xc004b40e) {
                if (__stack_chk_guard == local_30) {
                  uVar5 = FUN_ffffffff80c28f40(param_3,param_5);
                  return uVar5;
                }
                goto LAB_ffffffff80c28a72;
              }
              if (param_2 == 0xc004b40f) {
                if (__stack_chk_guard == local_30) {
                  uVar5 = FUN_ffffffff808a8c70(*param_3);
                  return uVar5;
                }
                goto LAB_ffffffff80c28a72;
              }
            }
            else {
              if (param_2 == 0xc008b404) goto LAB_ffffffff80c289f3;
              if (param_2 == 0xc010b402) {
                if (__stack_chk_guard == local_30) {
                  uVar5 = mp3_ioctl_open_session(param_3,param_5);
                  return uVar5;
                }
                goto LAB_ffffffff80c28a72;
              }
            }
          }
          else if (param_2 < 0xc020b40d) {
            if (param_2 == 0xc010b403) {
              if (__stack_chk_guard == local_30) {
                uVar5 = FUN_ffffffff80c29860(param_3,param_5);
                return uVar5;
              }
              goto LAB_ffffffff80c28a72;
            }
            if (param_2 == 0xc010b408) {
              if (__stack_chk_guard == local_30) {
                uVar5 = mp3_ioctl_get_debug_token(param_3,param_5);
                return uVar5;
              }
              goto LAB_ffffffff80c28a72;
            }
            if (param_2 == 0xc018b401) goto LAB_ffffffff80c289f8;
          }
          else if (param_2 < 0xc038b40c) {
            if (param_2 == 0xc020b40d) {
              if (__stack_chk_guard == local_30) {
                uVar5 = FUN_ffffffff80c28a80(param_3,param_5);
                return uVar5;
              }
              goto LAB_ffffffff80c28a72;
            }
            if (param_2 == 0xc028b409) {
              if (__stack_chk_guard == local_30) {
                uVar5 = FUN_ffffffff80c29d50(param_3);
                return uVar5;
              }
              goto LAB_ffffffff80c28a72;
            }
          }
          else {
            if (param_2 == 0xc038b40c) goto LAB_ffffffff80c289f8;
            if (param_2 == 0xc110b40a) {
              if (__stack_chk_guard == local_30) {
                uVar5 = tee_fetch_debug_strings(param_3);
                return uVar5;
              }
              goto LAB_ffffffff80c28a72;
            }
          }
          printf("unknown ioctl command %lx\n",param_2);
        }
LAB_ffffffff80c289f3:
        uVar5 = 0x16;
      }
    }
  }
LAB_ffffffff80c289f8:
  if (__stack_chk_guard == local_30) {
    return uVar5;
  }
LAB_ffffffff80c28a72:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar1 = (code *)invalidInstructionException();
  (*pcVar1)();
}

