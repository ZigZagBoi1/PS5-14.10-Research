// ioctl__hmddfu @ ffffffff8090afe0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmddfu(undefined8 param_1,long param_2,long *param_3,undefined8 param_4,long param_5)

{
  uint uVar1;
  long lVar2;
  long lVar3;
  code *pcVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  void *pvVar8;
  long lVar9;
  ulong uVar10;
  undefined8 uVar11;
  char *pcVar12;
  char *pcVar13;
  undefined8 *in_GS_OFFSET;
  undefined4 local_4c;
  undefined1 local_48;
  undefined1 local_47;
  undefined2 local_46;
  uint local_44;
  undefined1 local_40;
  undefined1 local_3f;
  undefined2 local_3e;
  long local_38;
  
  lVar9 = DAT_ffffffff83b5c390;
  local_38 = __stack_chk_guard;
  if (DAT_ffffffff83b5c3a4 == 0 && DAT_ffffffff83b5c3a0 == 0) {
    printf("[HMDDFU_ERR]%s::%d already detached, reject request\n","hmddfuIoctl",0x3b6);
    lVar9 = -0x11;
    goto LAB_ffffffff8090b75b;
  }
  if (param_2 < 0x8018a30d) {
    if (param_2 == 0x8001a311) {
      iVar6 = -1;
      if (param_3 != (long *)0x0) {
        lVar9 = *param_3;
        local_4c = 0x62;
        mtx_lock_flags(&DAT_ffffffff83b5c368,0,0,0);
        lVar2 = DAT_ffffffff83b5c390;
        if (DAT_ffffffff83b5c390 != 0) {
          local_4c._0_2_ = CONCAT11((char)lVar9,(undefined1)local_4c);
          local_44 = 0x620921;
          local_40 = *(undefined1 *)(DAT_ffffffff83b5c390 + 0x1c9);
          local_3f = 0;
          local_3e = 4;
          iVar6 = FUN_ffffffff80dce9b0
                            (*(undefined8 *)(DAT_ffffffff83b5c390 + 0x1d8),
                             *(undefined8 *)(DAT_ffffffff83b5c390 + 0x1d0),&local_44,&local_4c,0,0,
                             5000);
          if (((iVar6 != 0) &&
              (iVar6 = FUN_ffffffff80dce9b0
                                 (*(undefined8 *)(lVar2 + 0x1d8),*(undefined8 *)(lVar2 + 0x1d0),
                                  &local_44,&local_4c,0,0,5000), iVar6 != 0)) &&
             (iVar6 = FUN_ffffffff80dce9b0
                                (*(undefined8 *)(lVar2 + 0x1d8),*(undefined8 *)(lVar2 + 0x1d0),
                                 &local_44,&local_4c,0,0,5000), iVar6 != 0)) {
            uVar11 = usbd_errstr(iVar6);
            printf("hmddfu:usbd_do_request failed:%s\n",uVar11);
          }
          iVar6 = 0;
        }
        mtx_unlock_flags(&DAT_ffffffff83b5c368,0,0,0);
      }
    }
    else if (param_2 == 0x8008a312) {
      iVar6 = -1;
      if ((param_3 != (long *)0x0) && (lVar2 = *param_3, lVar2 != 0)) {
        mtx_lock_flags(&DAT_ffffffff83b5c368,0,0,0);
        local_4c = 0x4901a1;
        local_48 = *(undefined1 *)(lVar9 + 0x1c9);
        local_47 = 0;
        local_46 = 0xc;
        bzero(&local_44,0xc);
        iVar6 = FUN_ffffffff80dce9b0
                          (*(undefined8 *)(lVar9 + 0x1d8),*(undefined8 *)(lVar9 + 0x1d0),&local_4c,
                           &local_44,0,0,5000);
        if ((iVar6 != 0) &&
           ((iVar6 = FUN_ffffffff80dce9b0
                               (*(undefined8 *)(lVar9 + 0x1d8),*(undefined8 *)(lVar9 + 0x1d0),
                                &local_4c,&local_44,0,0,5000), iVar6 != 0 &&
            (iVar6 = FUN_ffffffff80dce9b0
                               (*(undefined8 *)(lVar9 + 0x1d8),*(undefined8 *)(lVar9 + 0x1d0),
                                &local_4c,&local_44,0,0,5000), iVar6 != 0)))) {
          printf("[HMDDFU_ERR]%s::%d usbd_do_request failed, ret=%d\n","hmddfuGetReport",0x335,iVar6
                );
        }
        mtx_unlock_flags(&DAT_ffffffff83b5c368,0,0,0);
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar7 = copyout(&local_44,lVar2,0xc);
        iVar6 = -0xe;
        if (iVar7 == 0) {
          iVar6 = 0;
        }
      }
    }
    else if (param_2 == 0x8018a30b) {
      iVar6 = -1;
      if ((param_3 != (long *)0x0) && (lVar2 = *param_3, lVar2 != 0)) {
        if (DAT_ffffffff83b5c390 == 0) {
          pcVar13 = "[HMDDFU_ERR]%s::%d request error\n";
          pcVar12 = "hmddfuSendInterruptData";
          uVar11 = 0x23c;
LAB_ffffffff8090b74b:
          printf(pcVar13,pcVar12,uVar11);
        }
        else {
          uVar1 = *(uint *)(param_3 + 1);
          uVar10 = (ulong)uVar1;
          if (*(ulong *)(DAT_ffffffff83b5c390 + 0x160) < uVar10) {
            pcVar13 = "[HMDDFU_ERR]%s::%d request error\n";
            pcVar12 = "hmddfuSendInterruptData";
            uVar11 = 0x248;
            goto LAB_ffffffff8090b74b;
          }
          pvVar8 = malloc(uVar10);
          if (pvVar8 != (void *)0x0) {
            copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
            iVar7 = copyin(lVar2,pvVar8,(long)(int)uVar1);
            iVar6 = -0xf;
            if (iVar7 != 0) goto LAB_ffffffff8090b8d6;
            memcpy(*(undefined8 *)(lVar9 + 0x170),pvVar8,uVar10);
            *(uint *)(lVar9 + 0x168) = uVar1;
            iVar6 = 0;
            mtx_lock_flags(&DAT_ffffffff83b5c368,0,0,0);
            usbd_transfer_start(*(undefined8 *)(lVar9 + 0x58));
            iVar7 = FUN_ffffffff8094c780
                              (&DAT_ffffffff83b5c380,&DAT_ffffffff83b5c350,
                               (int)(((long)DAT_ffffffff83b60440 * 3000000 + 999999U) / 1000000) *
                               DAT_ffffffff83b603d0,0,0x100);
            if (iVar7 == 0) {
              if (*(int *)(lVar9 + 0x180) < 0) {
                pcVar12 = "[HMDDFU_ERR]%s::%d timeout(2)\n";
                uVar11 = 0x267;
                goto LAB_ffffffff8090b726;
              }
            }
            else {
              pcVar12 = "[HMDDFU_ERR]%s::%d timeout(1)\n";
              uVar11 = 0x264;
LAB_ffffffff8090b726:
              printf(pcVar12,"hmddfuSendInterruptData",uVar11);
              iVar6 = -0x10;
            }
            mtx_unlock_flags(&DAT_ffffffff83b5c368,0,0,0);
            goto LAB_ffffffff8090b8d6;
          }
        }
        iVar6 = -0xc;
      }
    }
    else {
LAB_ffffffff8090b463:
      iVar6 = -0xd;
    }
  }
  else if (param_2 == 0x8018a30d) {
    iVar6 = -1;
    if ((param_3 != (long *)0x0) && (lVar2 = *param_3, lVar2 != 0)) {
      if (DAT_ffffffff83b5c390 == 0) {
        pcVar13 = "[HMDDFU_ERR]%s::%d request error\n";
        pcVar12 = "hmddfuSendBulkData";
        uVar11 = 0x2e0;
        goto LAB_ffffffff8090b74b;
      }
      uVar1 = *(uint *)(param_3 + 1);
      uVar10 = (ulong)uVar1;
      iVar6 = -0xc;
      if (uVar10 <= *(ulong *)(DAT_ffffffff83b5c390 + 0x198)) {
        pvVar8 = malloc(uVar10);
        if (pvVar8 == (void *)0x0) {
          printf("[HMDDFU_ERR]%s::%d malloc failed, size=%d\n","hmddfuSendBulkData",0x2f1,uVar10);
        }
        else {
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          iVar7 = copyin(lVar2,pvVar8,(long)(int)uVar1);
          iVar6 = -0xf;
          if (iVar7 == 0) {
            memcpy(*(undefined8 *)(lVar9 + 0x1a8),pvVar8,uVar10);
            *(uint *)(lVar9 + 0x1a0) = uVar1;
            iVar6 = 0;
            mtx_lock_flags(&DAT_ffffffff83b5c368,0,0,0);
            usbd_transfer_start(*(undefined8 *)(lVar9 + 0x60));
            iVar7 = FUN_ffffffff8094c780
                              (&DAT_ffffffff83b5c370,&DAT_ffffffff83b5c350,
                               (int)(((long)DAT_ffffffff83b60440 * 3000000 + 999999U) / 1000000) *
                               DAT_ffffffff83b603d0,0,0x100);
            if (iVar7 == 0) {
              if (*(int *)(lVar9 + 0x1b8) < 0) {
                printf("[HMDDFU_ERR]%s::%d timeout(2)\n","hmddfuSendBulkData",0x313);
                iVar6 = *(int *)(lVar9 + 0x1b8);
              }
            }
            else {
              printf("[HMDDFU_ERR]%s::%d timeout(1)\n","hmddfuSendBulkData",0x310);
              iVar6 = -0x10;
            }
            mtx_unlock_flags(&DAT_ffffffff83b5c368,0,0,0);
          }
LAB_ffffffff8090b8d6:
          free(pvVar8);
        }
      }
    }
  }
  else if (param_2 == 0x8018a314) {
    iVar6 = 0;
  }
  else {
    if (param_2 != 0x8028a30c) goto LAB_ffffffff8090b463;
    iVar6 = -1;
    if ((param_3 != (long *)0x0) && (lVar2 = *param_3, lVar2 != 0)) {
      lVar3 = param_3[2];
      if (DAT_ffffffff83b5c390 == 0 || lVar3 == 0) {
        pcVar13 = "[HMDDFU_ERR]%s::%d request error\n";
        pcVar12 = "hmddfuRecvInterruptData";
        uVar11 = 0x27b;
      }
      else {
        uVar1 = *(uint *)(param_3 + 1);
        local_44 = 0;
        pvVar8 = malloc(*(size_t *)(DAT_ffffffff83b5c390 + 0x128));
        if (pvVar8 != (void *)0x0) {
          iVar6 = 0;
          mtx_lock_flags(&DAT_ffffffff83b5c368,0,0,0);
          uVar10 = (ulong)*(uint *)(lVar9 + 0x14c);
          if (*(ulong *)(lVar9 + 0x128) < (ulong)*(uint *)(lVar9 + 0x14c)) {
            uVar10 = *(ulong *)(lVar9 + 0x128);
          }
          if (uVar10 == 0) {
            mtx_unlock_flags(&DAT_ffffffff83b5c368,0,0,0);
          }
          else {
            memcpy(pvVar8,*(undefined8 *)(lVar9 + 0x138),uVar10);
            bzero(*(void **)(lVar9 + 0x138),uVar10);
            *(undefined4 *)(lVar9 + 0x14c) = 0;
            iVar6 = 0;
            mtx_unlock_flags(&DAT_ffffffff83b5c368,0,0,0);
            uVar5 = (uint)uVar10;
            if (uVar1 < uVar5) {
              printf("[HMDDFU_ERR]%s::%d too large data...\n","hmddfuRecvInterruptData",0x2ac);
            }
            else {
              iVar6 = 0;
              local_44 = uVar5;
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              iVar7 = copyout(pvVar8,lVar2,(long)(int)uVar5);
              if (iVar7 == 0) {
                copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
                iVar7 = copyout(&local_44,lVar3,4);
                if (iVar7 == 0) goto LAB_ffffffff8090b85f;
                uVar10 = (ulong)local_44;
                pcVar12 = "[HMDDFU_ERR]%s::%d _hmddfuCopyout recv_size failed, size=%d\n";
                uVar11 = 0x2c8;
              }
              else {
                pcVar12 = "[HMDDFU_ERR]%s::%d _hmddfuCopyout buffer failed, size=%d\n";
                uVar11 = 0x2be;
              }
              printf(pcVar12,"hmddfuRecvInterruptData",uVar11,uVar10);
              iVar6 = -0xe;
            }
          }
LAB_ffffffff8090b85f:
          free(pvVar8);
          goto LAB_ffffffff8090b758;
        }
        pcVar13 = "[HMDDFU_ERR]%s::%d SCE_HMDDFU_DRIVER_ERROR_RESOURCE_SHORTAGE\n";
        pcVar12 = "hmddfuRecvInterruptData";
        uVar11 = 0x28a;
      }
      goto LAB_ffffffff8090b74b;
    }
  }
LAB_ffffffff8090b758:
  lVar9 = (long)iVar6;
LAB_ffffffff8090b75b:
  *(long *)(param_5 + 0x408) = lVar9;
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return 0;
}

