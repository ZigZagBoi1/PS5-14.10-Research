// ioctl__devact @ ffffffff80c5aea0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: cdevsw */

undefined8
ioctl__devact(undefined8 param_1,long param_2,ushort *param_3,undefined8 param_4,long param_5)

{
  ushort uVar1;
  code *pcVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  undefined8 uVar6;
  ulong uVar7;
  ushort *puVar8;
  undefined8 uVar9;
  char *pcVar10;
  ushort *puVar11;
  uint uVar12;
  undefined8 uVar13;
  undefined8 *in_GS_OFFSET;
  ushort local_448 [3];
  ushort local_442;
  undefined8 local_440;
  undefined8 local_438 [32];
  ulong local_338 [96];
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (param_2 == 0xc0104413) {
    iVar4 = 0;
    mtx_lock_flags(&DAT_ffffffff83e2fc30,0,0,0);
    if (DAT_ffffffff83e2fc10 == 0) {
      iVar4 = -0x7ff0f9fe;
    }
    else {
      if (DAT_ffffffff83e2fc10 != 2) {
        do {
          iVar4 = maybe__cv_wait_sig(&DAT_ffffffff83e2fc38,&DAT_ffffffff83e2fc18,0);
          if (iVar4 != 0) {
            iVar4 = -0x7ff0f9fc;
            goto LAB_ffffffff80c5b326;
          }
        } while (DAT_ffffffff83e2fc10 != 2);
        iVar4 = 0;
      }
LAB_ffffffff80c5b326:
      DAT_ffffffff83e2fc10 = 0;
      *(int *)(param_3 + 4) = DAT_ffffffff83e2fc14;
    }
    uVar13 = 0;
    mtx_unlock_flags(&DAT_ffffffff83e2fc30,0,0,0);
    *(int *)(param_3 + 6) = iVar4;
    goto LAB_ffffffff80c5bdd9;
  }
  if (param_2 != 0xc0144411) {
    sx_xlock(&DAT_ffffffff83e2fb98,0,0,0);
    uVar13 = 0xfffffffd;
    if (param_2 < 0xc0105306) {
      if (param_2 < 0xc00c440e) {
        if (param_2 < 0x4030440b) {
          if (param_2 == 0x40144401) {
            if (DAT_ffffffff83e2fc48 == '\0') {
              iVar4 = devActInitStatus(local_338);
              if (iVar4 == 0) {
                memcpy(&DAT_ffffffff827aa388,local_338,0x20);
                DAT_ffffffff83e2fc48 = '\x01';
              }
              else {
                printf("ERROR: %s(%d) devact init result %d\n","devact_ioctl_nolock",0x377,iVar4);
              }
            }
            local_338[0] = 0;
            if (DAT_ffffffff827aa390 == -0xd5adc80) {
              iVar3 = -0xf3c1000;
              iVar4 = -0xd5adc80;
            }
            else {
              iVar3 = FUN_ffffffff80706ca0(local_338);
              iVar4 = DAT_ffffffff827aa390;
              if (iVar3 != 0) {
                *(int *)(param_3 + 6) = DAT_ffffffff827aa38c;
                param_3[0] = 0xf000;
                param_3[1] = 0xf0c3;
                *(int *)(param_3 + 2) = iVar4;
                printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,0x800f0632);
                param_3[8] = 0x632;
                param_3[9] = 0x800f;
                goto LAB_ffffffff80c5bdc6;
              }
              iVar3 = (int)local_338[0] + 0x4effa200;
            }
            *(int *)(param_3 + 6) = DAT_ffffffff827aa38c;
            *(int *)param_3 = iVar3;
            *(int *)(param_3 + 2) = iVar4;
            param_3[8] = 0;
            param_3[9] = 0;
            goto LAB_ffffffff80c5bdc6;
          }
          if (param_2 != 0x40184402) goto switchD_ffffffff80c5b0e7_caseD_c0284404;
          local_338[0] = 0xffffffffffffffff;
          if (DAT_ffffffff83e2fc58 == '\x01') {
            puVar8 = (ushort *)&DAT_ffffffff83e2fc60;
            puVar11 = param_3;
LAB_ffffffff80c5b0a3:
            memcpy(puVar11,puVar8,0x10);
            param_3[10] = 0;
            param_3[0xb] = 0;
            goto LAB_ffffffff80c5bdc6;
          }
          uVar5 = FUN_ffffffff808ffa00(local_338);
          if (uVar5 == 0) {
            uVar12 = _sceSblDevActSmGetId(param_3,local_338[0],&DAT_ffffffff83e2fbb8);
            uVar5 = _sceSblDevActSmExit(local_338[0],&DAT_ffffffff83e2fbb8);
            if (uVar5 != 0) {
              pcVar10 = "ERROR: %s(%d) smexit:%d\n";
              uVar13 = 0xf5;
              goto LAB_ffffffff80c5ba35;
            }
            if (uVar12 == 0) {
              DAT_ffffffff83e2fc58 = '\x01';
              puVar11 = (ushort *)&DAT_ffffffff83e2fc60;
              puVar8 = param_3;
              goto LAB_ffffffff80c5b0a3;
            }
          }
          else {
            pcVar10 = "ERROR: %s(%d) smsrart:%d\n";
            uVar13 = 0xec;
LAB_ffffffff80c5ba35:
            printf(pcVar10,"sceSblDevActGetId",uVar13,uVar5);
            uVar12 = uVar5;
          }
          if (uVar12 < 0xffffff01) {
            printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,uVar12);
            *(uint *)(param_3 + 10) = uVar12;
          }
          else {
            *(uint *)(param_3 + 10) = -0x7ff0fa00 - uVar12;
          }
LAB_ffffffff80c5bdc6:
          uVar13 = 0;
        }
        else if (param_2 == 0x4030440b) {
          iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar4 == 0) goto LAB_ffffffff80c5b81a;
          local_338[0] = 0;
          iVar4 = FUN_ffffffff80706ca0(local_338);
          if ((iVar4 != 0) || (iVar4 = -0x7ff0fade, 0x58802e < local_338[0] >> 9)) {
            *(int *)(param_3 + 0x14) = iVar4;
            goto LAB_ffffffff80c5bdc6;
          }
          *(ulong *)(param_3 + 0x10) = local_338[0] + 0x4effa200;
          uVar12 = devActGenRequest(param_3);
          uVar13 = 0;
          uVar5 = 0;
          if (uVar12 != 0) {
            printf("ERROR: %s(%d) genRequest %08x\n","devact_ioctl_nolock",0x3e6,uVar12);
            if (0xffffff00 < uVar12) {
              *(uint *)(param_3 + 0x14) = -0x7ff0fa00 - uVar12;
              goto switchD_ffffffff80c5b0e7_caseD_c0284404;
            }
            printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,uVar12);
            uVar5 = uVar12;
          }
          *(uint *)(param_3 + 0x14) = uVar5;
        }
        else if (param_2 == 0xc00c440d) {
          iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar4 == 0) goto LAB_ffffffff80c5b81a;
          iVar4 = FUN_ffffffff80d0ef50(0x78030300,*(int *)(param_3 + 4));
          if (iVar4 != 0) {
            printf("ERROR: %s(%d) sceRegMgrSetInt failed 0x%08X\n","devact_ioctl_nolock",0x415,iVar4
                  );
          }
          local_338[0] = 0;
          iVar4 = FUN_ffffffff80706ca0(local_338);
          uVar7 = local_338[0] + 0x4effa200;
          if (0x58802e < local_338[0] >> 9) {
            uVar7 = 0x4effa200;
          }
          if (iVar4 != 0) {
            uVar7 = 0x4effa200;
          }
          iVar4 = FUN_ffffffff80d0ef50(0x78030200,uVar7 & 0xffffffff);
          if (iVar4 != 0) {
            printf("ERROR: %s(%d) sceRegMgrSetInt failed 0x%08X\n","devact_ioctl_nolock",0x421,iVar4
                  );
          }
          uVar13 = 0;
          if (DAT_ffffffff83e2fc50 == 0) {
            DAT_ffffffff83e2fc50 = uVar7;
          }
        }
      }
      else if (param_2 < 0xc0104412) {
        if ((param_2 == 0xc00c440e) || (param_2 == 0xc0104410)) {
          iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar4 == 0) goto LAB_ffffffff80c5b81a;
          iVar4 = FUN_ffffffff80d0f0a0(0x78030100,local_438);
          if (iVar4 == 0) {
            puVar8 = param_3 + 4;
            iVar4 = FUN_ffffffff80d0f0a0(0x78030300,puVar8);
            if (iVar4 != 0) {
              printf("ERROR: %s(%d) sceRegMgrGetInt failed 0x%08X\n","devact_ioctl_nolock",0x43d,
                     iVar4);
            }
            iVar4 = FUN_ffffffff80d0f0a0(0x78030200,param_3);
            if (iVar4 != 0) {
              printf("ERROR: %s(%d) sceRegMgrGetInt failed 0x%08X\n","devact_ioctl_nolock",0x441,
                     iVar4);
            }
            if ((int)local_438[0] != 1) {
              puVar8[0] = 0x60b;
              puVar8[1] = 0x800f;
            }
            local_338[0] = 0;
            iVar4 = FUN_ffffffff80706ca0(local_338);
            if ((iVar4 == 0) && (local_338[0] < 0xb1005e00)) {
              uVar7 = local_338[0] + 0x4effa200;
            }
            else {
              uVar7 = 0;
              puVar8[0] = 0x632;
              puVar8[1] = 0x800f;
            }
            *(int *)(param_3 + 2) = (int)uVar7 - *(int *)param_3;
            if (DAT_ffffffff83e2fc50 == 0) {
              DAT_ffffffff83e2fc50 = uVar7;
            }
            if (param_2 == 0xc0104410) {
              if (uVar7 < DAT_ffffffff83e2fc50) {
                puVar8[0] = 0x632;
                puVar8[1] = 0x800f;
              }
              else {
                *(int *)(param_3 + 6) = (int)uVar7 - (int)DAT_ffffffff83e2fc50;
              }
            }
          }
          else {
            printf("ERROR: %s(%d) sceRegMgrGetInt failed 0x%08X\n","devact_ioctl_nolock",0x437,iVar4
                  );
            param_3[4] = 0x632;
            param_3[5] = 0x800f;
          }
          goto LAB_ffffffff80c5bdc6;
        }
      }
      else if (param_2 == 0xc0104412) {
        uVar13 = 0;
        mtx_lock_flags(&DAT_ffffffff83e2fc30,0,0,0);
        if (DAT_ffffffff83e2fc10 == 0) {
          DAT_ffffffff83e2fc10 = 1;
        }
        mtx_unlock_flags(&DAT_ffffffff83e2fc30,0,0,0);
      }
      else if (param_2 == 0xc0104414) {
        iVar4 = *(int *)(param_3 + 4);
        uVar13 = 0;
        mtx_lock_flags(&DAT_ffffffff83e2fc30,0,0,0);
        DAT_ffffffff83e2fc10 = 2;
        DAT_ffffffff83e2fc14 = iVar4;
        cv_signal(&DAT_ffffffff83e2fc38);
        mtx_unlock_flags(&DAT_ffffffff83e2fc30,0,0,0);
        param_3[6] = 0;
        param_3[7] = 0;
      }
    }
    else {
      if (0xc0284402 < param_2) {
        switch(param_2) {
        case 0xc0284403:
          uVar9 = *(undefined8 *)param_3;
          uVar13 = 0;
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          iVar4 = copyin(uVar9,local_338,0x1e0);
          if (iVar4 == 0) {
            local_440 = 0xffffffffffffffff;
            uVar5 = FUN_ffffffff808ffa00(&local_440);
            if (uVar5 == 0) {
              uVar5 = _sceSblDevActSmSetStatus
                                (local_338,local_438,local_448,local_440,&DAT_ffffffff83e2fbb8);
              uVar12 = _sceSblDevActSmExit(local_440,&DAT_ffffffff83e2fbb8);
              if (uVar12 == 0) {
                if (uVar5 == 0) {
                  mtx_lock_flags(&DAT_ffffffff83e2fbf8,0,0,0);
                  _DAT_ffffffff83e2fbd8 = CONCAT44(DAT_ffffffff83e2fbdc,1);
                  cv_signal(&DAT_ffffffff83e2fc00);
                  mtx_unlock_flags(&DAT_ffffffff83e2fbf8,0,0,0);
                  memcpy(&DAT_ffffffff827aa388,local_438,0x20);
                  param_3[0x12] = 0;
                  param_3[0x13] = 0;
                  break;
                }
              }
              else {
                printf("ERROR: %s(%d) smexit:%d\n","devActSetStatus",0x112,uVar12);
                uVar5 = uVar12;
              }
            }
            else {
              printf("ERROR: %s(%d) smsrart:%d\n","devActSetStatus",0x108,uVar5);
            }
            printf("ERROR: %s(%d) sm result %d\n","devact_ioctl_nolock",0x396,uVar5);
            if (uVar5 < 0xffffff01) {
              printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,uVar5);
              *(uint *)(param_3 + 0x12) = uVar5;
            }
            else {
              *(uint *)(param_3 + 0x12) = -0x7ff0fa00 - uVar5;
            }
          }
          else {
            printf("ERROR: %s(%d) copyin fail\n","devact_ioctl_nolock",0x38c);
            param_3[0x12] = 0x60e;
            param_3[0x13] = 0x800f;
          }
          break;
        case 0xc0284405:
          uVar5 = devActDeleteStatus(local_338,local_438);
          if (uVar5 == 0) {
            memcpy(&DAT_ffffffff827aa388,local_338,0x20);
            param_3[0x12] = 0;
            param_3[0x13] = 0;
          }
          else {
            printf("ERROR: %s(%d) sm result %d\n","devact_ioctl_nolock",0x3aa,uVar5);
            if (uVar5 < 0xffffff01) {
              printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,uVar5);
              *(uint *)(param_3 + 0x12) = uVar5;
            }
            else {
              *(uint *)(param_3 + 0x12) = -0x7ff0fa00 - uVar5;
            }
          }
          goto LAB_ffffffff80c5bdc6;
        case 0xc028440a:
        case 0xc028440f:
          iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar4 == 0) goto LAB_ffffffff80c5b81a;
          uVar13 = 0x16;
          if ((*(uint *)(param_3 + 8) < 0x301) && (0x1f < *(uint *)(param_3 + 0x10))) {
            iVar4 = FUN_ffffffff80c5c2b0(*(undefined8 *)(param_3 + 4),local_338);
            uVar13 = 0xc;
            if (iVar4 == 0) {
              uVar5 = hmacAuthHeaderValue(local_338,*(int *)(param_3 + 8),local_438,
                                          param_2 != 0xc028440a);
              if (uVar5 == 0) {
                uVar9 = *(undefined8 *)(param_3 + 0xc);
                uVar6 = 0x20;
                goto LAB_ffffffff80c5c041;
              }
              pcVar10 = "ERROR: %s(%d) headerValue %08x\n";
              uVar13 = 0x3c9;
LAB_ffffffff80c5b592:
              printf(pcVar10,"devact_ioctl_nolock",uVar13,uVar5);
              if (uVar5 < 0xffffff01) {
                printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,uVar5);
                *(uint *)(param_3 + 0x12) = uVar5;
              }
              else {
                *(uint *)(param_3 + 0x12) = -0x7ff0fa00 - uVar5;
              }
              goto LAB_ffffffff80c5bdc6;
            }
          }
          break;
        case 0xc028440c:
          iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar4 == 0) goto LAB_ffffffff80c5b81a;
          uVar13 = 0x16;
          if ((*(uint *)(param_3 + 8) < 0x101) && (0xff < *(uint *)(param_3 + 0x10))) {
            iVar4 = FUN_ffffffff80c5c2b0(*(undefined8 *)(param_3 + 4),local_338);
            uVar13 = 0xc;
            if (iVar4 == 0) {
              uVar5 = FUN_ffffffff80c5c640
                                (local_338,*(int *)(param_3 + 8),local_438,*(int *)param_3);
              if (uVar5 != 0) {
                pcVar10 = "ERROR: %s(%d) responseBody %08x\n";
                uVar13 = 0x400;
                goto LAB_ffffffff80c5b592;
              }
              uVar9 = *(undefined8 *)(param_3 + 0xc);
              uVar6 = 0x100;
LAB_ffffffff80c5c041:
              uVar13 = 0xc;
              iVar4 = FUN_ffffffff80c5c510(local_438,uVar9,uVar6);
              if (iVar4 == 0) {
                param_3[0x12] = 0;
                param_3[0x13] = 0;
                goto LAB_ffffffff80c5bdc6;
              }
            }
          }
        }
        goto switchD_ffffffff80c5b0e7_caseD_c0284404;
      }
      if (param_2 == 0xc0105306) {
        iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar4 != 0) {
          local_438[0] = 0xffffffffffffffff;
          iVar4 = FUN_ffffffff807eb5d0();
          if ((iVar4 == 0) && (iVar4 = FUN_ffffffff807eb6b0(), iVar4 == 0)) {
            uVar5 = 0x800f0632;
            param_3[1] = 0xffff;
LAB_ffffffff80c5bcd5:
            printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,uVar5);
            *(uint *)(param_3 + 6) = uVar5;
          }
          else {
            uVar5 = FUN_ffffffff80d90e80(4,0xf0,0x10,local_338);
            if (uVar5 == 0) {
              uVar5 = FUN_ffffffff808ffa00(local_438);
              if (uVar5 == 0) {
                iVar4 = _sceSblDevActSmCheckPassCodeData
                                  (local_338,&local_440,local_448,local_438[0],&DAT_ffffffff83e2fbb8
                                  );
                iVar3 = _sceSblDevActSmExit(local_438[0],&DAT_ffffffff83e2fbb8);
                if (iVar3 != 0) {
                  printf("ERROR: %s(%d) smexit:%d\n","getPassCodeStatus",0x2f3,iVar4);
                }
                if (iVar4 == 0) {
                  uVar5 = 0x800f0632;
                  if ((ushort)local_440 < 10000 && local_448[0] != 0xffff) {
                    uVar5 = 0;
                    param_3[1] = local_448[0];
                  }
                }
                else {
                  printf("ERROR: %s(%d) checkPassCodeData ret=%d\n","getPassCodeStatus",0x2f7,iVar4)
                  ;
                  uVar5 = 0x800f0632;
                }
              }
              else {
                pcVar10 = "getPassCodeStatus";
                uVar13 = 0x2ec;
LAB_ffffffff80c5b7f3:
                printf("ERROR: %s(%d) smsrart:%d\n",pcVar10,uVar13,uVar5);
              }
            }
LAB_ffffffff80c5b7fd:
            if (uVar5 < 0xffffff01) {
              if (uVar5 != 0) goto LAB_ffffffff80c5bcd5;
              param_3[6] = 0;
              param_3[7] = 0;
            }
            else {
              *(uint *)(param_3 + 6) = -0x7ff0fa00 - uVar5;
            }
          }
          goto LAB_ffffffff80c5bdc6;
        }
      }
      else if (param_2 == 0xc0105307) {
        iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar4 != 0) {
          uVar1 = *param_3;
          local_438[0] = 0xffffffffffffffff;
          iVar4 = FUN_ffffffff807eb5d0();
          if ((iVar4 == 0) && (iVar4 = FUN_ffffffff807eb6b0(), iVar4 == 0)) {
            uVar5 = 0x800f0625;
          }
          else {
            uVar5 = 0x800f0616;
            if (0xd8ee < (ushort)(uVar1 + 0xd8f0)) {
              uVar5 = FUN_ffffffff808ffa00(local_438);
              if (uVar5 != 0) {
                pcVar10 = "setPassCode";
                uVar13 = 0x321;
                goto LAB_ffffffff80c5b7f3;
              }
              iVar4 = _sceSblDevActSmGenPassCodeData
                                (uVar1,-(ushort)(uVar1 == 0xffff),local_338,local_438[0],
                                 &DAT_ffffffff83e2fbb8);
              iVar3 = _sceSblDevActSmExit(local_438[0],&DAT_ffffffff83e2fbb8);
              if (iVar3 != 0) {
                printf("ERROR: %s(%d) smexit:%d\n","setPassCode",0x328,iVar4);
              }
              if (iVar4 == 0) {
                uVar5 = FUN_ffffffff80d90d30(4,0xf0,0x10,local_338);
                goto LAB_ffffffff80c5b7fd;
              }
              printf("ERROR: %s(%d) genData ret=%d\n","setPassCode",0x32c,iVar4);
              uVar5 = 0x800f0605;
            }
          }
          goto LAB_ffffffff80c5bcd5;
        }
      }
      else {
        if (param_2 != 0xc0105308) goto switchD_ffffffff80c5b0e7_caseD_c0284404;
        iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar4 != 0) {
          uVar1 = *param_3;
          local_440 = 0xffffffffffffffff;
          iVar4 = FUN_ffffffff807eb5d0();
          if ((iVar4 == 0) && (iVar4 = FUN_ffffffff807eb6b0(), iVar4 == 0)) {
            uVar5 = 0x800f0625;
LAB_ffffffff80c5bda0:
            printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0xb1,uVar5);
          }
          else {
            uVar5 = FUN_ffffffff80d90e80(4,0xf0,0x10,local_338);
            if (uVar5 == 0) {
              uVar5 = FUN_ffffffff808ffa00(&local_440);
              if (uVar5 == 0) {
                iVar4 = _sceSblDevActSmCheckPassCodeData
                                  (local_338,local_448,&local_442,local_440,&DAT_ffffffff83e2fbb8);
                iVar3 = _sceSblDevActSmExit(local_440,&DAT_ffffffff83e2fbb8);
                if (iVar3 != 0) {
                  printf("ERROR: %s(%d) smexit:%d\n","checkPassCode",0x282,iVar4);
                }
                if (iVar4 == 0) {
                  uVar5 = 0x800f0632;
                  if ((local_448[0] < 10000) && (local_442 != 0xffff)) {
                    iVar4 = FUN_ffffffff80c5ab50();
                    if (iVar4 == 0) {
                      uVar5 = 0x800f0633;
                    }
                    else {
                      if (local_448[0] == uVar1) {
                        uVar12 = 0;
                        if (local_442 == 0) {
                          param_3[1] = 0;
                          uVar5 = 0;
                          goto LAB_ffffffff80c5bd85;
                        }
LAB_ffffffff80c5c0e2:
                        local_442 = 0;
                      }
                      else {
                        local_442 = local_442 + 1;
                        uVar12 = 0x800f062a;
                        if (4 < local_442) {
                          deleteActCode();
                          uVar12 = 0x800f0633;
                          goto LAB_ffffffff80c5c0e2;
                        }
                      }
                      iVar4 = FUN_ffffffff808ffa00(&local_440);
                      if (iVar4 == 0) {
                        iVar4 = _sceSblDevActSmGenPassCodeData
                                          (local_448[0],local_442,local_438,local_440,
                                           &DAT_ffffffff83e2fbb8);
                        iVar3 = _sceSblDevActSmExit(local_440,&DAT_ffffffff83e2fbb8);
                        if (iVar3 != 0) {
                          printf("ERROR: %s(%d) smexit:%d\n","checkPassCode",0x2ba,uVar12);
                        }
                        if (iVar4 == 0) {
                          uVar5 = FUN_ffffffff80d90d30(4,0xf0,0x10,local_438);
                          if (uVar5 == 0) {
                            param_3[1] = local_442;
                            goto LAB_ffffffff80c5c117;
                          }
                        }
                        else {
                          printf("ERROR: %s(%d) genData ret=%d\n","checkPassCode",0x2be,iVar4);
                          uVar5 = 0x800f0605;
                        }
                      }
                      else {
                        printf("ERROR: %s(%d) smsrart:%d\n","checkPassCode",0x2b3,iVar4);
LAB_ffffffff80c5c117:
                        uVar5 = uVar12;
                      }
                    }
                  }
                }
                else {
                  printf("ERROR: %s(%d) checkData ret=%d\n","checkPassCode",0x286,iVar4);
                  uVar5 = 0x800f0632;
                }
              }
              else {
                printf("ERROR: %s(%d) smsrart:%d\n","checkPassCode",0x278,uVar5);
              }
            }
LAB_ffffffff80c5bd85:
            if (uVar5 < 0xffffff01) {
              if (uVar5 != 0) goto LAB_ffffffff80c5bda0;
              uVar5 = 0;
            }
            else {
              uVar5 = 0x800f0600 - uVar5;
            }
          }
          *(uint *)(param_3 + 6) = uVar5;
          goto LAB_ffffffff80c5bdc6;
        }
      }
LAB_ffffffff80c5b81a:
      uVar13 = 1;
    }
switchD_ffffffff80c5b0e7_caseD_c0284404:
    sx_xunlock(&DAT_ffffffff83e2fb98,0,0);
    goto LAB_ffffffff80c5bdd9;
  }
  mtx_lock_flags(&DAT_ffffffff83e2fbf8,0,0,0);
  uVar5 = 0x10;
  if (DAT_ffffffff83e2fbdc == -1) {
    if (DAT_ffffffff83e2fbd8 != 2) {
      _DAT_ffffffff83e2fbd8 = 0;
    }
    uVar5 = 0;
    do {
      iVar4 = DAT_ffffffff83e2fbd8;
      if (DAT_ffffffff83e2fbd8 != 0) goto joined_r0xffffffff80c5b2d5;
      _DAT_ffffffff83e2fbd8 = (ulong)*(uint *)(*(long *)(param_5 + 8) + 0xbc) << 0x20;
      iVar3 = maybe__cv_wait_sig(&DAT_ffffffff83e2fc00,&DAT_ffffffff83e2fbe0,0);
    } while (iVar3 == 0);
    uVar5 = 4;
joined_r0xffffffff80c5b2d5:
    if (DAT_ffffffff83e2fbd8 == 2) {
      uVar5 = 0x28;
      _DAT_ffffffff83e2fbd8 = CONCAT44(0xffffffff,DAT_ffffffff83e2fbd8);
      goto LAB_ffffffff80c5b2f2;
    }
    uVar12 = 0;
    _DAT_ffffffff83e2fbd8 = -0x100000000;
    mtx_unlock_flags(&DAT_ffffffff83e2fbf8,0,0,0);
    if (iVar4 == 0) goto LAB_ffffffff80c5b304;
  }
  else {
LAB_ffffffff80c5b2f2:
    mtx_unlock_flags(&DAT_ffffffff83e2fbf8,0,0,0);
LAB_ffffffff80c5b304:
    uVar12 = uVar5 | 0x800f0600;
  }
  *(uint *)(param_3 + 8) = uVar12;
  uVar13 = 0;
LAB_ffffffff80c5bdd9:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar13;
}

