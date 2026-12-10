// ioctl__dngl @ ffffffff8052ca80  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__dngl(long param_1,long param_2,long *param_3,undefined8 param_4,long param_5)

{
  long lVar1;
  long lVar2;
  ulong uVar3;
  char cVar4;
  int iVar5;
  uint uVar6;
  char *pcVar7;
  void *__ptr;
  ulong uVar8;
  undefined8 uVar9;
  undefined8 *in_GS_OFFSET;
  bool bVar10;
  
  lVar2 = DAT_ffffffff83698d08;
  if (DAT_ffffffff83698d08 == 0) {
    return 0x13;
  }
  lVar1 = *(long *)(param_1 + 0xa8);
  *(long *)(DAT_ffffffff83698d08 + 0x68) = lVar1;
  if (lVar1 == 0) {
    return 0x13;
  }
  iVar5 = FUN_ffffffff808117c0(*(undefined8 *)(param_5 + 0x140));
  lVar1 = DAT_ffffffff83698d08;
  if (iVar5 == 0) {
    printf("ERROR: %s(%d) check ACL\n","usb_dongle_ioctl",0x189);
    return 1;
  }
  if (*(int *)(lVar2 + 0x5c) != 1) {
    printf("ERROR: %s(%d) usb dongle does not attached\n","usb_dongle_ioctl",399);
    return 0x13;
  }
  if (param_2 != 0xc030558e) {
    if (param_2 != 0xc030558f) {
      return 0xffffffea;
    }
    lVar2 = *param_3;
    uVar3 = param_3[1];
    uVar8 = 0x16;
    if ((DAT_ffffffff83698d08 != 0 && lVar2 != 0) && uVar3 < 0x4001) {
      pcVar7 = malloc(0x4000);
      FUN_ffffffff80acee80(pcVar7,0,0x4000);
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      uVar8 = copyin(lVar2,pcVar7,uVar3);
      if ((int)uVar8 == 0) {
        lVar2 = lVar1 + 0x18;
        mtx_lock_flags(lVar2,0,0,0);
        *(char **)(lVar1 + 0x40) = pcVar7;
        *(char **)(lVar1 + 0x48) = pcVar7;
        *(int *)(lVar1 + 0x50) = (int)uVar3;
        *(int *)(lVar1 + 0x54) = (int)uVar3;
        *(undefined4 *)(lVar1 + 0x58) = 0;
        *(undefined4 *)(lVar1 + 0x60) = 0;
        if ((((*pcVar7 == 'P') && (pcVar7[1] == 'G')) && (pcVar7[2] == '\x02')) &&
           (pcVar7[3] == '\0')) {
          cVar4 = pcVar7[8];
          uVar9 = 0;
          if (cVar4 == '\0') {
            cVar4 = pcVar7[9];
            uVar9 = 1;
            if (cVar4 == '\0') {
              cVar4 = pcVar7[10];
              uVar9 = 2;
              if (cVar4 == '\0') {
                cVar4 = pcVar7[0xb];
                uVar9 = 3;
                if (cVar4 == '\0') {
                  cVar4 = pcVar7[0xc];
                  uVar9 = 4;
                  if (cVar4 == '\0') {
                    cVar4 = pcVar7[0xd];
                    uVar9 = 5;
                    if (cVar4 == '\0') {
                      cVar4 = pcVar7[0xe];
                      uVar9 = 6;
                      if (cVar4 == '\0') {
                        cVar4 = pcVar7[0xf];
                        uVar9 = 7;
                        if (cVar4 == '\0') {
                          usbd_transfer_start(*(undefined8 *)(lVar1 + 0x30));
                          if (*(int *)(lVar1 + 0x60) == 0) {
                            do {
                              ipmi_sleep_e322f0(lVar1 + 0x60,lVar1,0,"dngl_bw",
                                                (int)(((long)DAT_ffffffff83b60440 * 5000000 +
                                                      999999U) / 1000000) * DAT_ffffffff83b603d0,0,
                                                0x100);
                            } while (*(int *)(lVar1 + 0x60) == 0);
                          }
                          if ((*(int *)(lVar1 + 0x54) != 0) ||
                             (*(int *)(lVar1 + 0x58) != *(int *)(lVar1 + 0x50))) {
                            printf("ERROR: %s(%d) data remain %dbyte\n","usb_dongle_bulk_write",
                                   0x318);
                          }
                          *(undefined8 *)(lVar1 + 0x54) = 0;
                          *(undefined4 *)(lVar1 + 0x50) = 0;
                          *(undefined8 *)(lVar1 + 0x40) = 0;
                          *(undefined8 *)(lVar1 + 0x48) = 0;
                          *(undefined4 *)(lVar1 + 0x60) = 0;
                          mtx_unlock_flags(lVar2,0,0,0);
                          FUN_ffffffff80acee80(pcVar7,0,0x4000);
                          free(pcVar7);
                          return 0;
                        }
                      }
                    }
                  }
                }
              }
            }
          }
          printf("ERROR: %s(%d) Reserved index %d => 0x%02x\n","checkChallengeCmd",0x3bf,uVar9,cVar4
                );
        }
        printf("ERROR: %s(%d) challenge data invalid\n","usb_dongle_bulk_write",0x2fe);
        mtx_unlock_flags(lVar2,0,0,0);
        FUN_ffffffff80acee80(pcVar7,0,0x4000);
        uVar8 = 0x16;
      }
      else {
        printf("ERROR: %s(%d) copyin from %p (%ld byte) fail\n","usb_dongle_bulk_write",0x2e2,lVar2,
               uVar3);
      }
      free(pcVar7);
    }
    printf("ERROR: %s(%d) _usbDongleWrite ret=0x%08x\n","usb_dongle_ioctl",0x1a0);
    return uVar8;
  }
  lVar2 = param_3[2];
  uVar3 = param_3[3];
  uVar8 = 0x16;
  if ((DAT_ffffffff83698d08 == 0 || 0x4000 < uVar3) ||
      ((ulong *)(param_3 + 4) == (ulong *)0x0 || lVar2 == 0)) goto LAB_ffffffff8052cfb3;
  __ptr = malloc(0x4000);
  FUN_ffffffff80acee80(__ptr,0,0x4000);
  mtx_lock_flags(lVar1 + 0x18,0,0,0);
  *(void **)(lVar1 + 0x40) = __ptr;
  *(void **)(lVar1 + 0x48) = __ptr;
  *(int *)(lVar1 + 0x50) = (int)uVar3;
  *(int *)(lVar1 + 0x54) = (int)uVar3;
  *(undefined4 *)(lVar1 + 0x58) = 0;
  *(undefined4 *)(lVar1 + 0x60) = 0;
  usbd_transfer_start(*(undefined8 *)(lVar1 + 0x38));
  if (*(int *)(lVar1 + 0x60) == 0) {
    uVar6 = 0;
    do {
      ipmi_sleep_e322f0(lVar1 + 0x60,lVar1,0,"dngl_br",
                        (int)(((long)DAT_ffffffff83b60440 * 5000000 + 999999U) / 1000000) *
                        DAT_ffffffff83b603d0,0,0x100);
      if (*(int *)(lVar1 + 0x60) != 0) break;
      bVar10 = uVar6 < 2;
      uVar6 = uVar6 + 1;
    } while (bVar10);
  }
  if (*(uint *)(lVar1 + 0x58) <= uVar3) {
    pcVar7 = *(char **)(lVar1 + 0x40);
    if (pcVar7 != (char *)0x0) {
      if (*pcVar7 == 'P') {
        if (pcVar7[1] == 'G') {
          if (pcVar7[2] == '\x03') {
            if (pcVar7[3] == '\0') {
              cVar4 = pcVar7[8];
              uVar9 = 0;
              if (cVar4 == '\0') {
                cVar4 = pcVar7[9];
                uVar9 = 1;
                if (cVar4 == '\0') {
                  cVar4 = pcVar7[10];
                  uVar9 = 2;
                  if (cVar4 == '\0') {
                    cVar4 = pcVar7[0xb];
                    uVar9 = 3;
                    if (cVar4 == '\0') {
                      cVar4 = pcVar7[0xc];
                      uVar9 = 4;
                      if (cVar4 == '\0') {
                        cVar4 = pcVar7[0xd];
                        uVar9 = 5;
                        if (cVar4 == '\0') {
                          cVar4 = pcVar7[0xe];
                          uVar9 = 6;
                          if (cVar4 == '\0') {
                            cVar4 = pcVar7[0xf];
                            uVar9 = 7;
                            if (cVar4 == '\0') {
                              param_3[4] = (ulong)*(uint *)(lVar1 + 0x58);
                              *(undefined8 *)(lVar1 + 0x54) = 0;
                              *(undefined4 *)(lVar1 + 0x50) = 0;
                              *(undefined8 *)(lVar1 + 0x40) = 0;
                              *(undefined8 *)(lVar1 + 0x48) = 0;
                              *(undefined4 *)(lVar1 + 0x60) = 0;
                              goto LAB_ffffffff8052cf54;
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
              printf("ERROR: %s(%d) Reserved index %d => 0x%02x\n","checkResponseCmd",0x3eb,uVar9,
                     cVar4);
              goto LAB_ffffffff8052cf3a;
            }
            pcVar7 = "ERROR: %s(%d) Status 0x%02x\n";
            uVar9 = 0x3df;
          }
          else {
            pcVar7 = "ERROR: %s(%d) Action 0x%02x\n";
            uVar9 = 0x3da;
          }
        }
        else {
          pcVar7 = "ERROR: %s(%d) Mode 0x%02x\n";
          uVar9 = 0x3d5;
        }
      }
      else {
        pcVar7 = "ERROR: %s(%d) Version 0x%02x\n";
        uVar9 = 0x3d0;
      }
      printf(pcVar7,"checkResponseCmd",uVar9);
    }
LAB_ffffffff8052cf3a:
    printf("ERROR: %s(%d) response data invalid\n","usb_dongle_bulk_read",0x368);
  }
LAB_ffffffff8052cf54:
  mtx_unlock_flags(lVar1 + 0x18,0,0,0);
  copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
  uVar6 = copyout(__ptr,lVar2,uVar3);
  uVar8 = (ulong)uVar6;
  FUN_ffffffff80acee80(__ptr,0,0x4000);
  free(__ptr);
  if (uVar6 == 0) {
    return 0;
  }
LAB_ffffffff8052cfb3:
  printf("ERROR: %s(%d) _usbDongleRead ret=0x%08x\n","usb_dongle_ioctl",0x1a6,uVar8);
  return uVar8;
}

