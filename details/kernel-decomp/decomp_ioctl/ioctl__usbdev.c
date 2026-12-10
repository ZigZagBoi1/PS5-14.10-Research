// ioctl__usbdev @ ffffffff80ed21c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__usbdev(undefined8 param_1,long param_2,int *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  long lVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  ulong uVar6;
  long lVar7;
  long local_58;
  long local_50;
  long local_48;
  char local_3e;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar6 = FUN_ffffffff806a4c60(&local_58);
  if ((int)uVar6 != 0) goto LAB_ffffffff80ed24e1;
  iVar3 = FUN_ffffffff80ed3b50(local_58,&local_50,0);
  uVar6 = 6;
  if (iVar3 != 0) goto LAB_ffffffff80ed24e1;
  uVar6 = 0xfffffffd;
  uVar5 = *(uint *)(local_58 + 0x24);
  if ((uVar5 & 2) == 0) {
    local_48 = 0;
joined_r0xffffffff80ed222e:
    lVar7 = local_48;
    if ((uVar5 & 1) != 0) goto LAB_ffffffff80ed2444;
LAB_ffffffff80ed22d6:
    if ((int)uVar6 == -3) {
LAB_ffffffff80ed22df:
      pcVar1 = *(code **)(*(long *)(lVar7 + 0xa0) + 0x10);
      if (2 < ((ulong)((long)&LAB_ffffffff80476830 + -(long)pcVar1) >> 3 | -(long)pcVar1 << 0x3d)) {
        acl_free(&DAT_ffffffff82e45070,pcVar1);
      }
      uVar4 = (*pcVar1)(lVar7,param_2,param_3,uVar5);
      lVar2 = local_58;
      uVar6 = (ulong)uVar4;
      if (uVar4 == 0xfffffffd) {
        if (local_3e == '\0') {
          FUN_ffffffff80ed3da0(local_58,&local_50,lVar7,uVar5);
          iVar3 = FUN_ffffffff80ed3b50(lVar2,&local_50,1);
          uVar6 = 6;
          if (iVar3 != 0) goto LAB_ffffffff80ed24e1;
        }
        pcVar1 = *(code **)(*(long *)(lVar7 + 0xa0) + 0x18);
        if (2 < ((ulong)((long)&LAB_ffffffff80476830 + -(long)pcVar1) >> 3 | -(long)pcVar1 << 0x3d))
        {
          acl_free(&DAT_ffffffff82e45090,pcVar1,lVar7,uVar5);
        }
        uVar5 = (*pcVar1)(lVar7,param_2,param_3,uVar5);
        uVar6 = 0x19;
        if (uVar5 != 0xfffffffd) {
          uVar6 = (ulong)uVar5;
        }
        if ((int)uVar6 == 0) {
          if (*(char *)(*(long *)(lVar7 + 200) + 0x713) != '\0') {
            do {
              while( true ) {
                FUN_ffffffff80ed3da0(local_58,&local_50);
                iVar3 = DAT_ffffffff83b60440 + 0x7f;
                if (-1 < DAT_ffffffff83b60440) {
                  iVar3 = DAT_ffffffff83b60440;
                }
                usb_pause_mtx(0,iVar3 >> 7);
                iVar3 = FUN_ffffffff80ed3b50(local_58,&local_50,1);
                if (iVar3 == 0) break;
                iVar3 = FUN_ffffffff80ed3b50(local_58,&local_50,0);
                if (iVar3 != 0) {
                  uVar6 = 6;
                  goto LAB_ffffffff80ed24e1;
                }
              }
            } while (*(char *)(*(long *)(lVar7 + 200) + 0x713) != '\0');
          }
          goto LAB_ffffffff80ed24d0;
        }
      }
    }
  }
  else {
    if (param_2 < 0x8004667e) {
      if (param_2 == 0x4004667a) {
        *param_3 = 0;
        goto LAB_ffffffff80ed22cb;
      }
      if (param_2 == 0x8004667d) {
        if (*param_3 == 0) {
          *(undefined8 *)(local_48 + 0xb8) = 0;
        }
        else {
          uVar6 = 0x10;
          if (*(long *)(local_48 + 0xb8) != 0) goto joined_r0xffffffff80ed243e;
          *(undefined8 *)(local_48 + 0xb8) = *(undefined8 *)(param_5 + 8);
        }
        goto LAB_ffffffff80ed22cb;
      }
    }
    else {
      if (param_2 != 0x8004667e) {
        if (param_2 == 0x80047476) {
          if (*(long *)(local_48 + 0xb8) != 0) {
            uVar6 = (ulong)(*param_3 !=
                           *(int *)(*(long *)(*(long *)(local_48 + 0xb8) + 0xb38) + 0x28));
            goto joined_r0xffffffff80ed222e;
          }
          uVar6 = 0x16;
        }
        goto joined_r0xffffffff80ed243e;
      }
LAB_ffffffff80ed22cb:
      uVar6 = 0;
    }
joined_r0xffffffff80ed243e:
    lVar7 = local_48;
    if ((uVar5 & 1) == 0) goto LAB_ffffffff80ed22d6;
LAB_ffffffff80ed2444:
    uVar6 = 0;
    lVar7 = local_50;
    if (param_2 < 0x8004667e) {
      if (param_2 != 0x4004667a) {
        if (param_2 == 0x8004667d) {
          if (*param_3 == 0) {
            *(undefined8 *)(local_50 + 0xb8) = 0;
          }
          else {
            uVar6 = 0x10;
            if (*(long *)(local_50 + 0xb8) == 0) {
              *(undefined8 *)(local_50 + 0xb8) = *(undefined8 *)(param_5 + 8);
              goto LAB_ffffffff80ed24d0;
            }
          }
          goto LAB_ffffffff80ed24d2;
        }
        goto LAB_ffffffff80ed22df;
      }
      *param_3 = 0;
LAB_ffffffff80ed24d0:
      uVar6 = 0;
    }
    else {
      uVar6 = 0;
      if (param_2 != 0x8004667e) {
        if (param_2 != 0x80047476) goto LAB_ffffffff80ed22df;
        if (*(long *)(local_50 + 0xb8) == 0) {
          uVar6 = 0x16;
        }
        else {
          uVar6 = (ulong)(*param_3 != *(int *)(*(long *)(*(long *)(local_50 + 0xb8) + 0xb38) + 0x28)
                         );
        }
      }
    }
  }
LAB_ffffffff80ed24d2:
  FUN_ffffffff80ed3da0(local_58,&local_50);
LAB_ffffffff80ed24e1:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar6;
}

