// ioctl__g_dev @ ffffffff80d06d10  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (strong) */

ulong ioctl__g_dev(long param_1,long param_2,ulong *param_3,ulong param_4,long param_5)

{
  int iVar1;
  long lVar2;
  code *UNRECOVERED_JUMPTABLE;
  undefined8 uVar3;
  void *__ptr;
  ulong uVar4;
  uint uVar5;
  ulong uVar6;
  ulong *puVar7;
  ulong uVar8;
  char *pcVar9;
  undefined8 *puVar10;
  ulong uVar11;
  size_t __size;
  ulong uVar12;
  undefined8 *in_GS_OFFSET;
  bool bVar13;
  uint local_80 [2];
  undefined8 local_78;
  undefined8 local_70;
  undefined1 local_68 [48];
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar2 = *(long *)(param_1 + 0xb0);
  local_80[0] = (uint)param_2 >> 0x10 & 0x1fff;
  puVar10 = *(undefined8 **)(lVar2 + 0x18);
  if (0x41006488 < param_2) {
    if (param_2 < 0x80046485) {
      if (param_2 == 0x41006489) {
        pcVar9 = "GEOM::ident";
        goto LAB_ffffffff80d0711f;
      }
      if (param_2 == 0x4400648a) {
        if (puVar10 == (undefined8 *)0x0) {
          uVar4 = 2;
        }
        else {
          strlcpy(param_3,*puVar10,0x400);
          uVar4 = 0;
        }
      }
      else {
        if (param_2 != 0x4400648d) goto switchD_ffffffff80d06e1e_caseD_40086482;
        uVar4 = g_io_getattr("GEOM::physpath",lVar2,local_80,param_3);
        if ((int)uVar4 == 0) {
          bVar13 = (char)*param_3 == '\0';
          goto LAB_ffffffff80d070bd;
        }
      }
    }
    else if (param_2 < 0xc080648f) {
      if (param_2 == 0x80046485) {
        if ((int)*param_3 == 0) {
          uVar4 = FUN_ffffffff809f53a0(0,0,param_5);
          return uVar4;
        }
        local_78 = 0;
        local_80[1] = 0x40;
        local_70 = 0x7fffffffffffffff;
        uVar4 = g_io_getattr("GEOM::kerneldump",lVar2,local_80 + 1,&local_78);
        if ((int)uVar4 == 0) {
          uVar3 = devtoname(param_1);
          uVar4 = FUN_ffffffff809f53a0(local_68,uVar3,param_5);
          if ((int)uVar4 == 0) {
            *(byte *)(param_1 + 8) = *(byte *)(param_1 + 8) | 0x80;
            uVar4 = 0;
          }
        }
      }
      else {
        if (param_2 != 0x80106488) goto switchD_ffffffff80d06e1e_caseD_40086482;
        uVar11 = *param_3;
        uVar8 = param_3[1];
        uVar6 = (ulong)*(uint *)(puVar10 + 10);
        if (uVar11 >> 0x20 == 0) {
          uVar4 = (uVar11 & 0xffffffff) % uVar6;
        }
        else {
          uVar4 = (long)uVar11 % (long)uVar6;
        }
        if (uVar4 == 0) {
          if (uVar8 >> 0x20 == 0) {
            uVar4 = (uVar8 & 0xffffffff) % uVar6;
          }
          else {
            uVar4 = (long)uVar8 % (long)uVar6;
          }
          if ((0 < (long)uVar8) && (uVar4 == 0)) {
            while( true ) {
              uVar12 = uVar8;
              if (DAT_ffffffff82b0d9e8 != 0) {
                uVar6 = (ulong)*(uint *)(*(long *)(lVar2 + 0x18) + 0x50);
                uVar12 = DAT_ffffffff82b0d9e8 * uVar6;
                if (uVar8 < DAT_ffffffff82b0d9e8 * uVar6) {
                  uVar12 = uVar8;
                }
              }
              uVar4 = g_delete_data(lVar2,uVar11,uVar12,uVar6);
              if (((int)uVar4 != 0) ||
                 (((((*(uint *)(param_5 + 0xa0) != 0 || (*(int *)(param_5 + 0xa4) != 0)) ||
                    (*(int *)(param_5 + 0xa8) != 0)) || (*(int *)(param_5 + 0xac) != 0)) &&
                  (((uVar4 = 0, (~*(uint *)(param_5 + 0x3b0) & *(uint *)(param_5 + 0xa0)) != 0 ||
                    ((~*(uint *)(param_5 + 0x3b4) & *(uint *)(param_5 + 0xa4)) != 0)) ||
                   (((~*(uint *)(param_5 + 0x3b8) & *(uint *)(param_5 + 0xa8)) != 0 ||
                    ((~*(uint *)(param_5 + 0x3bc) & *(uint *)(param_5 + 0xac)) != 0)))))))) break;
              uVar6 = *(ulong *)(param_5 + 8);
              uVar8 = uVar8 - uVar12;
              uVar11 = uVar11 + uVar12;
              if ((((((*(uint *)(uVar6 + 0x1b8) != 0) || (*(int *)(uVar6 + 0x1bc) != 0)) ||
                    (*(int *)(uVar6 + 0x1c0) != 0)) || (*(int *)(uVar6 + 0x1c4) != 0)) &&
                  ((((uVar4 = 0, (~*(uint *)(param_5 + 0x3b0) & *(uint *)(uVar6 + 0x1b8)) != 0 ||
                     ((~*(uint *)(param_5 + 0x3b4) & *(uint *)(uVar6 + 0x1bc)) != 0)) ||
                    ((~*(uint *)(param_5 + 0x3b8) & *(uint *)(uVar6 + 0x1c0)) != 0)) ||
                   (uVar5 = ~*(uint *)(param_5 + 0x3bc) & *(uint *)(uVar6 + 0x1c4),
                   uVar6 = (ulong)uVar5, uVar5 != 0)))) || (uVar4 = 0, (long)uVar8 < 1)) break;
            }
            goto LAB_ffffffff80d07325;
          }
        }
        printf("%s: offset=%jd length=%jd\n","g_dev_ioctl",uVar11,uVar8);
        uVar4 = 0x16;
      }
    }
    else if (param_2 == 0xc080648f) {
      __ptr = (void *)0x0;
      uVar11 = 0;
      puVar7 = (ulong *)0x0;
      __size = 0;
      if ((char)*param_3 == '\x03') {
        uVar4 = 0x16;
        if (((ulong)(uint)param_3[0xd] == 0) || (param_3[0xf] == 0)) goto LAB_ffffffff80d07325;
        __size = (ulong)(uint)param_3[0xd] << 6;
        puVar7 = param_3 + 1;
        __ptr = malloc(__size);
        uVar11 = param_3[0xf];
        param_3[0xf] = (ulong)__ptr;
      }
      uVar4 = bio_zone(param_3,lVar2);
      if ((__size != 0 && (char)*param_3 == '\x03') && (int)uVar4 == 0) {
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        uVar4 = copyout(__ptr,uVar11,__size);
      }
      if (puVar7 != (ulong *)0x0 && uVar11 != 0) {
        puVar7[0xe] = uVar11;
      }
      if (__ptr != (void *)0x0) {
        uVar4 = uVar4 & 0xffffffff;
        free(__ptr);
      }
    }
    else {
      if (param_2 != 0xc148648e) goto switchD_ffffffff80d06e1e_caseD_40086482;
      uVar4 = 0x16;
      if ((uint)param_3[8] < 0x101) {
        uVar4 = g_io_getattr(param_3,lVar2,param_3 + 8,param_3 + 9);
        return uVar4;
      }
    }
    goto LAB_ffffffff80d07325;
  }
  if (param_2 < 0x40046483) {
    if (param_2 == 0x20006487) {
      uVar4 = g_io_flush(lVar2);
      return uVar4;
    }
    if (param_2 != 0x40046480) {
      if (param_2 == 0x40046482) {
        pcVar9 = "GEOM::fwsectors";
        goto LAB_ffffffff80d070a4;
      }
      goto switchD_ffffffff80d06e1e_caseD_40086482;
    }
    iVar1 = *(int *)(puVar10 + 10);
    *(int *)param_3 = iVar1;
    bVar13 = iVar1 == 0;
    goto LAB_ffffffff80d070bd;
  }
  switch(param_2) {
  case 0x40086481:
    bVar13 = puVar10[9] == 0;
    *param_3 = puVar10[9];
    break;
  case 0x40086482:
  case 0x40086483:
  case 0x40086484:
  case 0x40086485:
  case 0x40086487:
  case 0x40086488:
  case 0x40086489:
  case 0x4008648a:
switchD_ffffffff80d06e1e_caseD_40086482:
    UNRECOVERED_JUMPTABLE = *(code **)(puVar10[3] + 0x78);
    if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
      if (0xac < ((ulong)((long)&LAB_ffffffff80473f20 + -(long)UNRECOVERED_JUMPTABLE) >> 3 |
                 -(long)UNRECOVERED_JUMPTABLE << 0x3d)) {
        param_4 = param_4 & 0xffffffff;
        acl_free(&DAT_ffffffff82b0dab0,UNRECOVERED_JUMPTABLE);
        puVar10 = *(undefined8 **)(lVar2 + 0x18);
      }
      if (__stack_chk_guard == local_38) {
                    /* WARNING: Could not recover jumptable at 0xffffffff80d07110. Too many branches
                        */
                    /* WARNING: Treating indirect jump as call */
        uVar4 = (*UNRECOVERED_JUMPTABLE)
                          (puVar10,param_2,param_3,param_4,param_5,UNRECOVERED_JUMPTABLE);
        return uVar4;
      }
      goto LAB_ffffffff80d0733e;
    }
    uVar4 = 0xfffffffd;
    goto LAB_ffffffff80d07325;
  case 0x40086486:
    pcVar9 = "GEOM::frontstuff";
LAB_ffffffff80d0711f:
    uVar4 = g_io_getattr(pcVar9,lVar2,local_80,param_3);
    goto LAB_ffffffff80d07325;
  case 0x4008648b:
    uVar5 = *(uint *)((long)puVar10 + 0x54);
    goto LAB_ffffffff80d07133;
  case 0x4008648c:
    uVar5 = *(uint *)(puVar10 + 0xb);
LAB_ffffffff80d07133:
    *param_3 = (ulong)uVar5;
    uVar4 = 0;
    goto LAB_ffffffff80d07325;
  default:
    if (param_2 != 0x40046483) goto switchD_ffffffff80d06e1e_caseD_40086482;
    pcVar9 = "GEOM::fwheads";
LAB_ffffffff80d070a4:
    uVar4 = g_io_getattr(pcVar9,lVar2,local_80,param_3);
    if ((int)uVar4 != 0) goto LAB_ffffffff80d07325;
    bVar13 = (int)*param_3 == 0;
  }
LAB_ffffffff80d070bd:
  uVar4 = (ulong)((uint)bVar13 * 2);
LAB_ffffffff80d07325:
  if (__stack_chk_guard == local_38) {
    return uVar4;
  }
LAB_ffffffff80d0733e:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  UNRECOVERED_JUMPTABLE = (code *)invalidInstructionException();
  (*UNRECOVERED_JUMPTABLE)();
}

