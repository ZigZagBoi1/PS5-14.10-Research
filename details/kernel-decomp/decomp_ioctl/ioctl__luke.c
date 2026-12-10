// ioctl__luke @ ffffffff80cd6ef0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: A:message-prefix | other evidence: luke_ioctl (cdevsw) */

undefined8
ioctl__luke(undefined8 param_1,long param_2,ushort *param_3,undefined8 param_4,long param_5)

{
  char cVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  long lVar4;
  int *piVar5;
  code *pcVar6;
  byte bVar7;
  undefined8 *puVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  int *piVar13;
  undefined8 uVar14;
  ulong uVar15;
  char *pcVar16;
  int iVar17;
  bool bVar18;
  undefined4 local_a94;
  undefined4 local_a90;
  undefined4 local_a8c;
  undefined4 local_a88;
  uint local_a84;
  undefined8 local_a80;
  undefined4 *local_a78;
  undefined8 local_a70;
  undefined1 *local_a68;
  undefined8 local_a08;
  undefined4 *local_a00;
  undefined8 *local_9f8;
  undefined1 *local_9f0;
  undefined4 local_990 [6];
  undefined1 local_978 [104];
  uint local_910;
  uint uStack_90c;
  undefined8 uStack_908;
  ulong local_900;
  uint local_8f8;
  int local_8f4;
  undefined4 local_8c4;
  undefined8 local_828;
  undefined8 local_7f8;
  undefined8 local_7f0;
  undefined8 local_7e8;
  undefined8 local_7e0;
  undefined4 local_7d8;
  undefined4 local_7d4;
  byte local_7c3;
  undefined8 local_748;
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar4 = *(long *)(param_5 + 8);
  local_a94 = *(undefined4 *)(lVar4 + 0xbc);
  cVar1 = *(char *)(lVar4 + 0xc81);
  bVar18 = cVar1 == '\0';
  local_a90 = *(undefined4 *)(lVar4 + 0x5d4);
  iVar10 = 0;
  iVar11 = 0;
  local_a8c = *(undefined4 *)(lVar4 + 0x5d8);
  local_a88 = 1;
  local_a84 = (uint)bVar18;
  mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
  piVar5 = (int *)(&DAT_ffffffff82ac7798)[DAT_ffffffff82ac7790];
  piVar13 = (int *)0x0;
  if (piVar5 != (int *)0x0) {
    if ((((piVar5[0x18] == 0) && (piVar5[0x1a] == 0)) && (piVar5[0x19] == 0)) && (0 < piVar5[0x16]))
    {
      piVar5[0x16] = piVar5[0x16] + 1;
      piVar13 = piVar5;
    }
    else {
      piVar13 = (int *)0x0;
    }
  }
  mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
  if (0xc0108e14 < param_2) {
    if (param_2 < 0xc0208e19) {
      if (param_2 < 0xc0148e1e) {
        if (param_2 == 0xc0108e15) {
          iVar11 = sceCameraDevClose(*(undefined4 *)param_3,*(undefined4 *)(param_3 + 2),
                                     *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
          FUN_ffffffff80da1d20
                    (*(undefined4 *)param_3,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          driver_mode_update(*(undefined4 *)(DAT_ffffffff82ac77b8 + 0x118));
          goto LAB_ffffffff80cd878a;
        }
        if (param_2 == 0xc0108e1f) {
          local_910 = 0;
          uStack_90c = 0;
          local_a08 = 0;
          local_a80 = 0;
          FUN_ffffffff804e1160(*(undefined4 *)(param_3 + 4),*(undefined4 *)(param_3 + 2),&local_910)
          ;
          FUN_ffffffff804e1240(*(undefined4 *)(param_3 + 4),*(undefined4 *)(param_3 + 2),&local_a08)
          ;
          FUN_ffffffff804e1390(*(undefined4 *)(param_3 + 4),*(undefined4 *)(param_3 + 2),&local_a80)
          ;
          FUN_ffffffff80ba0850();
          if (DAT_ffffffff82ac851c == 0) {
            DAT_ffffffff82ac85a0 = *(int *)(param_3 + 2);
            DAT_ffffffff82ac85a4 = *(undefined4 *)(param_3 + 4);
          }
          else {
            DAT_ffffffff82ac85b0 = *(int *)(param_3 + 2);
            DAT_ffffffff82ac85b4 = *(undefined4 *)(param_3 + 4);
          }
          DAT_ffffffff82ac851c = 3;
          DAT_ffffffff82ac8520 =
               DAT_ffffffff82ac8520 | (uint)local_a08 | local_910 | (uint)local_a80;
          DAT_ffffffff82ac8524 =
               DAT_ffffffff82ac8524 | local_a08._4_4_ | uStack_90c | local_a80._4_4_;
          FUN_ffffffff80ba0880();
          FUN_ffffffff80ba0850();
          _DAT_ffffffff82ac7804 = 0;
          FUN_ffffffff80ba0880();
          goto LAB_ffffffff80cd812a;
        }
        if (param_2 != 0xc0108e26) goto switchD_ffffffff80cd700a_caseD_c0088e0b;
        iVar10 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 4),&local_910,0x10);
        puVar8 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
        if (iVar10 == 0) {
          if (CONCAT44(uStack_908._4_4_,(undefined4)uStack_908) != 0) {
            puVar8 = &local_a08;
            iVar10 = FUN_ffffffff80ba0d40
                               (CONCAT44(uStack_908._4_4_,(undefined4)uStack_908),puVar8,0x10);
            if (iVar10 != 0) {
              pcVar16 = "luke_ioctl";
              uVar14 = 0xe5f;
              goto LAB_ffffffff80cd810b;
            }
          }
          uStack_908 = puVar8;
          iVar11 = FUN_ffffffff80cd9910(uStack_90c);
          if (iVar11 == 0) {
            iVar11 = sceCameraDevVideoSync
                               (*(undefined4 *)param_3,&local_910,
                                *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),(uint)bVar18);
          }
          goto LAB_ffffffff80cd812a;
        }
        pcVar16 = "luke_ioctl";
        uVar14 = 0xe57;
LAB_ffffffff80cd810b:
        printf("[KE]%s::%d ERROR: ",pcVar16,uVar14);
        pcVar16 = "copyin failed(%x)\n";
LAB_ffffffff80cd8119:
        printf(pcVar16,iVar10);
      }
      else {
        switch(param_2) {
        case 0xc0188e16:
          iVar11 = -0x7fd20000;
          iVar10 = -0x7fd20000;
          if (*(int *)param_3 != 0) {
            if (*(long *)(param_3 + 4) == 0) goto LAB_ffffffff80cd812a;
            mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
            if (((piVar13 == (int *)0x0) || (piVar13[0x18] != 0)) ||
               ((piVar13[0x1a] != 0 || ((piVar13[0x19] != 0 || (piVar13[0x15] == 0)))))) {
              mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
              iVar11 = -0x7fd1fff0;
              goto LAB_ffffffff80cd812a;
            }
            iVar10 = *piVar13;
            mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
            iVar11 = -0x7fd1fff0;
            if (iVar10 == 1 && cVar1 == '\0') goto LAB_ffffffff80cd812a;
            FUN_ffffffff80ba0850();
            iVar10 = FUN_ffffffff80da1ed0(*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*piVar13);
            FUN_ffffffff80ba0880();
            if (iVar10 == 0) goto LAB_ffffffff80cd812a;
            mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
            DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc | *(uint *)(param_3 + 8);
            piVar13[0x33] = 0;
            mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
            iVar10 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 4),&local_910,0x68);
            if (iVar10 != 0) {
              pcVar16 = "luke_ioctl";
              uVar14 = 0xdb7;
              goto LAB_ffffffff80cd810b;
            }
            iVar10 = ref_waitResumeCam(piVar13);
            if (iVar10 == 0) {
              FUN_ffffffff80ba0850();
              DAT_ffffffff82ac83d0 = 0;
              FUN_ffffffff80ba0880();
              iVar11 = FUN_ffffffff804e10d0(&local_910,&DAT_ffffffff82ac85a0);
              if ((iVar11 == 0) &&
                 ((((local_8f4 != 0xf0 && DAT_ffffffff82ac861c == 0xf0 ||
                    (local_8c4 != 0xf0 && DAT_ffffffff82ac864c == 0xf0)) ||
                   (local_8f4 == 0xf0 && DAT_ffffffff82ac861c != 0xf0)) ||
                  (DAT_ffffffff82ac864c != 0xf0 && local_8c4 == 0xf0)))) {
                bVar7 = 1;
              }
              else {
                bVar7 = 0;
              }
              iVar10 = sceCameraDevSetConfig
                                 (piVar13,*(undefined4 *)param_3,&local_910,
                                  *(undefined4 *)(param_3 + 10),1,0,&local_a94);
              FUN_ffffffff80ba0850();
              DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc & ~*(uint *)(param_3 + 8);
              DAT_ffffffff82ac77d0 = DAT_ffffffff82ac77d0 | 2;
              DAT_ffffffff82ac83d0 = 1;
              FUN_ffffffff80ba0880();
              mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
              piVar13[0x33] = 0;
              mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
              if (iVar10 != 0) break;
              if ((bool)(bVar7 ^ 1 | iVar11 != 0)) {
                iVar17 = 0;
                iVar10 = 0;
                if (iVar11 != 0) break;
              }
              else {
                uVar12 = *(uint *)(*(long *)(param_5 + 8) + 0x5d4);
                iVar11 = FUN_ffffffff80cd97c0(&local_910);
                iVar17 = 0;
                if (uVar12 < 0x4000000) {
                  iVar17 = iVar11;
                }
              }
              uVar12 = *(uint *)(*(long *)(param_5 + 8) + 0x5d4);
              iVar10 = FUN_ffffffff80cd9860(piVar13,&local_910,1);
              if (0x3ffffff < uVar12) {
                iVar10 = iVar17;
              }
            }
          }
          break;
        case 0xc0188e17:
        case 0xc0188e19:
        case 0xc0188e1b:
        case 0xc0188e1c:
        case 0xc0188e1d:
        case 0xc0188e1e:
        case 0xc0188e1f:
        case 0xc0188e20:
        case 0xc0188e21:
        case 0xc0188e22:
        case 0xc0188e23:
        case 0xc0188e24:
        case 0xc0188e25:
        case 0xc0188e26:
        case 0xc0188e27:
        case 0xc0188e28:
        case 0xc0188e29:
        case 0xc0188e2a:
        case 0xc0188e2b:
        case 0xc0188e2c:
        case 0xc0188e2d:
        case 0xc0188e2e:
          goto switchD_ffffffff80cd700a_caseD_c0088e0b;
        case 0xc0188e18:
          bzero(&local_910,0x68);
          iVar11 = FUN_ffffffff804e2dd0
                             (*(undefined4 *)param_3,&local_910,
                              *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          if (iVar11 < 0) {
            printf("[KE]%s::%d ERROR: ","luke_ioctl",0xe40);
            printf(" sceCameraDevGetConfig:%x pid:%d handle:%x\n",iVar11,
                   *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*(undefined4 *)param_3);
            goto LAB_ffffffff80cd812a;
          }
          if (*(long *)(param_3 + 4) == 0) goto LAB_ffffffff80cd812a;
          iVar11 = FUN_ffffffff80ba0d90(&local_910,*(long *)(param_3 + 4),0x68);
          if (iVar11 == 0) goto LAB_ffffffff80cd8832;
          pcVar16 = "luke_ioctl";
          uVar14 = 0xe46;
          goto LAB_ffffffff80cd7f56;
        case 0xc0188e1a:
          iVar11 = sceCameraDevStop(*(undefined4 *)param_3,*(undefined4 *)(param_3 + 2),
                                    *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          FUN_ffffffff80ba0850();
          DAT_ffffffff82ac850c = 1;
          DAT_ffffffff82ac8518 = 1;
          iVar10 = FUN_ffffffff80da1430(*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          if (iVar10 == 0) {
            DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc & ~*(uint *)(param_3 + 8);
          }
LAB_ffffffff80cd7fc1:
          FUN_ffffffff80ba0880();
          goto LAB_ffffffff80cd812a;
        case 0xc0188e2f:
          FUN_ffffffff80ba0850();
          iVar10 = FUN_ffffffff80da2140
                             (*(undefined4 *)param_3,param_3 + 2,*(undefined4 *)(param_3 + 10));
          FUN_ffffffff80ba0880();
          break;
        default:
          if (param_2 == 0xc0148e1e) {
            mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
            iVar11 = 0;
            if (((piVar13 != (int *)0x0) && (*piVar13 == 0)) &&
               ((piVar13[0x18] == 0 && ((piVar13[0x1a] == 0 && (piVar13[0x19] == 0)))))) {
              iVar11 = 2 - (uint)(piVar13[0x15] == 0);
            }
          }
          else {
            if (param_2 != 0xc0148e2b) goto switchD_ffffffff80cd700a_caseD_c0088e0b;
            mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
            iVar11 = 0;
            if ((((piVar13 != (int *)0x0) && (*piVar13 == 1)) && (piVar13[0x18] == 0)) &&
               ((piVar13[0x1a] == 0 && (piVar13[0x19] == 0)))) {
              iVar11 = (uint)(piVar13[0x15] != 0) * 5 + 1;
            }
          }
          iVar10 = DAT_ffffffff82ac851c;
          mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
          *(int *)param_3 = iVar11;
          *(int *)(param_3 + 6) = iVar10;
          iVar10 = 0;
        }
      }
    }
    else if (param_2 < 0xc0388e1c) {
      if (param_2 == 0xc0208e19) {
        FUN_ffffffff80ba0850();
        DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc | 0x40;
        FUN_ffffffff80ba0880();
        iVar10 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 8),&local_910,0x18);
        if (iVar10 == 0) {
          iVar11 = sceCameraDevStart(*(undefined4 *)param_3,*(undefined4 *)(param_3 + 2),&local_910,
                                     *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          FUN_ffffffff80ba0850();
          DAT_ffffffff82ac77cc = (DAT_ffffffff82ac77cc | *(uint *)(param_3 + 0xc)) & 0xffffffbf;
          FUN_ffffffff80ba0880();
          if (iVar11 == 0) {
            FUN_ffffffff80ba0850();
            DAT_ffffffff82ac850c = 1;
            DAT_ffffffff82ac8518 = 1;
            FUN_ffffffff80ba0880();
            iVar11 = set_resume_request(*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),
                                        *(undefined4 *)param_3);
          }
          goto LAB_ffffffff80cd812a;
        }
        pcVar16 = "luke_ioctl";
        uVar14 = 0xd59;
        goto LAB_ffffffff80cd810b;
      }
      if (param_2 == 0xc0308e14) {
        local_a08 = CONCAT44(local_a08._4_4_,0xffffffff);
        FUN_ffffffff80ba0850();
        DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc | 0x20;
        FUN_ffffffff80ba0880();
        sceCameraDevOpen(*(undefined4 *)param_3,*(undefined4 *)(param_3 + 2),
                         *(undefined4 *)(param_3 + 4),*(undefined8 *)(param_3 + 0x10),
                         *(undefined4 *)(param_3 + 10),*(undefined4 *)(param_3 + 6),
                         *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),&local_a08,bVar18,
                         *(undefined4 *)(param_3 + 0x14));
        FUN_ffffffff80ba0850();
        DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc & 0xffffffdf;
        FUN_ffffffff80ba0880();
        *(uint *)(param_3 + 0xc) = (uint)local_a08;
        local_910 = *(uint *)(*(long *)(param_5 + 8) + 0xbc);
        uStack_90c = (uint)local_a08;
        uStack_908._0_4_ = *(undefined4 *)(param_3 + 6);
        local_900 = 0xffffffffffffffff;
        local_8f8 = *(uint *)(param_3 + 0x14);
        uStack_908._4_4_ = (uint)bVar18;
        mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
        iVar11 = FUN_ffffffff80da1af0(&local_910);
        if (iVar11 != 0) {
          printf("[KE]%s::%d ERROR: ","luke_ioctl",0xd36);
          printf("regist procMode failed(%x)\n",iVar11);
          FUN_ffffffff80ba0880();
          goto LAB_ffffffff80cd812a;
        }
LAB_ffffffff80cd7ec6:
        driver_mode_update(*(undefined4 *)(DAT_ffffffff82ac77b8 + 0x118));
        goto LAB_ffffffff80cd878a;
      }
      if (param_2 != 0xc0388e1b) goto switchD_ffffffff80cd700a_caseD_c0088e0b;
      mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
      if (((piVar13 == (int *)0x0) || (piVar13[0x18] != 0)) ||
         ((piVar13[0x1a] != 0 || ((piVar13[0x19] != 0 || (piVar13[0x15] == 0))))))
      goto LAB_ffffffff80cd7dbb;
      iVar10 = *piVar13;
      mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
      iVar11 = -0x7fd1fff0;
      if (iVar10 == 1 && cVar1 == '\0') goto LAB_ffffffff80cd812a;
      FUN_ffffffff80ba0850();
      iVar10 = FUN_ffffffff80da1ed0(*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*piVar13);
      FUN_ffffffff80ba0880();
      if (iVar10 == 0) goto LAB_ffffffff80cd812a;
      FUN_ffffffff80ba0850();
      DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc | 0x100;
      FUN_ffffffff80ba0880();
      iVar11 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 0x14),&local_a08,0x2c);
      if (iVar11 != 0) {
        uVar14 = 0xf33;
        goto LAB_ffffffff80cd831f;
      }
      iVar11 = ref_waitResumeCam(piVar13);
      if (iVar11 != 0) goto LAB_ffffffff80cd812a;
      if (*(int *)(param_3 + 4) == 2) {
        iVar10 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 0x10),&local_910,0x74);
        if (iVar10 == 0) {
          iVar10 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 8),local_990,4);
          if (iVar10 == 0) {
            local_a80 = CONCAT44(local_a80._4_4_,*(int *)(param_3 + 2));
            local_a70 = *(undefined8 *)(param_3 + 0xc);
            local_a68 = *(undefined1 **)(param_3 + 0x18);
            local_a78 = local_990;
            if (local_a68 != (undefined1 *)0x0 && *(int *)(param_3 + 2) == 0x1e) {
              iVar10 = FUN_ffffffff80ba0d40(local_a68,local_978,8);
              if (iVar10 != 0) {
                uVar14 = 0xf66;
                goto LAB_ffffffff80cd8f55;
              }
              local_a68 = local_978;
            }
            iVar10 = sceCameraDevSetAttributeSingle
                               (piVar13,*(undefined4 *)param_3,&local_910,&local_a08,&local_a80,
                                &local_a94);
            goto LAB_ffffffff80cd91f1;
          }
          uVar14 = 0xf59;
        }
        else {
          uVar14 = 0xf53;
        }
LAB_ffffffff80cd8f55:
        pcVar16 = "luke_ioctl";
        goto LAB_ffffffff80cd810b;
      }
      if (*(int *)(param_3 + 4) == 1) {
        iVar10 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 0x10),&local_910,0x74);
        if (iVar10 != 0) {
          pcVar16 = "luke_ioctl";
          uVar14 = 0xf43;
          goto LAB_ffffffff80cd810b;
        }
        iVar10 = sceCameraDevSetAttribute
                           (piVar13,*(undefined4 *)param_3,&local_910,&local_a08,&local_a94);
      }
      else {
        printf("[KE]%s::%d ERROR: ","luke_ioctl",0xf70);
        printf("invalid attribute type =%d\n",*(undefined4 *)(param_3 + 4));
        iVar10 = -0x7fd20000;
      }
LAB_ffffffff80cd91f1:
      FUN_ffffffff80ba0850();
      DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc & 0xfffffeff;
      FUN_ffffffff80ba0880();
    }
    else {
      if (1 < param_2 - 0xc0468e02U) {
        if (param_2 == 0xc0388e1c) {
          FUN_ffffffff80ba0850();
          DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc | 0x80;
          FUN_ffffffff80ba0880();
          if (*(int *)(param_3 + 4) == 2) {
            iVar11 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 0x10),&local_910,0x74);
            if (iVar11 != 0) {
              uVar14 = 0xfa1;
LAB_ffffffff80cd831f:
              printf("[KE]%s::%d ERROR: ","luke_ioctl",uVar14);
              pcVar16 = "copyin failed(%x)\n";
              goto LAB_ffffffff80cd832d;
            }
            local_990[0] = 0;
            local_a00 = local_990;
            local_9f0 = local_978;
            local_a08 = (ulong)*(uint *)(param_3 + 2);
            if ((*(long *)(param_3 + 0xc) == 0) ||
               (uVar12 = *(uint *)(param_3 + 2) - 0x20, 2 < uVar12)) {
              local_9f8 = (undefined8 *)0x0;
            }
            else {
              iVar11 = FUN_ffffffff80ba0d40
                                 (*(long *)(param_3 + 0xc),&local_a80,
                                  *(undefined4 *)(&DAT_ffffffff81b132e8 + (ulong)uVar12 * 4));
              local_9f8 = &local_a80;
              if (iVar11 != 0) {
                uVar14 = 0xfc7;
                goto LAB_ffffffff80cd831f;
              }
            }
            iVar11 = sceCameraDevGetAttributeSingle
                               (piVar13,*(undefined4 *)param_3,&local_910,&local_a08,
                                *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),1);
            if (iVar11 == 0) {
              iVar10 = FUN_ffffffff80ba0d90(local_a00,*(undefined8 *)(param_3 + 8),4);
              if (iVar10 == 0) {
                if (((*(long *)(param_3 + 0xc) == 0) || (2 < *(int *)(param_3 + 2) - 0x20U)) ||
                   (iVar10 = FUN_ffffffff80ba0d90
                                       (local_9f8,*(long *)(param_3 + 0xc),
                                        *(undefined4 *)
                                         (&DAT_ffffffff81b132e8 +
                                         (ulong)(*(int *)(param_3 + 2) - 0x20U) * 4)), iVar10 == 0))
                {
                  if ((((uint)local_a08 != 0x1e) || (*(long *)(param_3 + 0x18) == 0)) ||
                     (iVar10 = FUN_ffffffff80ba0d90(local_9f0,*(long *)(param_3 + 0x18),8),
                     iVar10 == 0)) goto LAB_ffffffff80cd836f;
                  uVar14 = 0xff7;
                  iVar11 = iVar10;
                }
                else {
                  uVar14 = 0xfeb;
                  iVar11 = iVar10;
                }
              }
              else {
                uVar14 = 0xfd7;
                iVar11 = iVar10;
              }
LAB_ffffffff80cd8680:
              printf("[KE]%s::%d ERROR: ","luke_ioctl",uVar14);
              printf("copyout failed(%x)\n",iVar11);
              goto LAB_ffffffff80cd812a;
            }
          }
          else {
            if (*(int *)(param_3 + 4) == 1) {
              iVar11 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 0x10),&local_910,0x74);
              if (iVar11 != 0) {
                uVar14 = 0xf8b;
                goto LAB_ffffffff80cd831f;
              }
              iVar11 = FUN_ffffffff804e42a0
                                 (piVar13,*(undefined4 *)param_3,&local_910,
                                  *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),1);
              if ((iVar11 != 0) ||
                 (iVar10 = FUN_ffffffff80ba0d90(&local_910,*(undefined8 *)(param_3 + 0x10),0x70),
                 iVar10 == 0)) goto LAB_ffffffff80cd836f;
              uVar14 = 0xf97;
              iVar11 = iVar10;
              goto LAB_ffffffff80cd8680;
            }
            printf("[KE]%s::%d ERROR: ","luke_ioctl",0xffe);
            printf("invalid attribute type =%d\n",*(undefined4 *)(param_3 + 4));
            iVar11 = -0x7fd20000;
          }
LAB_ffffffff80cd836f:
          FUN_ffffffff80ba0850();
          DAT_ffffffff82ac77cc = DAT_ffffffff82ac77cc & 0xffffff7f;
          FUN_ffffffff80ba0880();
          goto LAB_ffffffff80cd812a;
        }
        if (param_2 != 0xc0388e1d) goto switchD_ffffffff80cd700a_caseD_c0088e0b;
        bzero(&local_910,0x208);
        bzero(local_978,0x68);
        bzero(local_990,0x18);
        bzero(&local_a08,0x74);
        bzero(&local_a80,0x74);
        mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
        if ((((piVar13 == (int *)0x0) || (piVar13[0x18] != 0)) || (piVar13[0x1a] != 0)) ||
           ((piVar13[0x19] != 0 || (piVar13[0x15] == 0)))) goto LAB_ffffffff80cd7dbb;
        iVar17 = *piVar13;
        mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
        iVar11 = -0x7fd1fff0;
        iVar10 = iVar11;
        if (iVar17 == 1 && cVar1 == '\0') goto switchD_ffffffff80cd700a_caseD_c0088e09;
        FUN_ffffffff80ba0850();
        iVar10 = FUN_ffffffff80da1ed0(*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*piVar13);
        if (iVar10 == 0) goto LAB_ffffffff80cd7fc1;
        FUN_ffffffff80da2020
                  (*(undefined4 *)param_3,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*piVar13);
        FUN_ffffffff80ba0880();
        iVar11 = FUN_ffffffff80ba0d40(*(undefined8 *)(param_3 + 4),&local_910,0x208);
        if (iVar11 != 0) {
          uVar14 = 0xe9e;
          goto LAB_ffffffff80cd831f;
        }
        mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
        uVar15 = (ulong)DAT_ffffffff82ac8508;
        local_7e8 = *(undefined8 *)(DAT_ffffffff82ac77b8 + 0x128 + uVar15 * 8);
        local_7f8 = *(undefined8 *)(DAT_ffffffff82ac77b8 + 0x88);
        local_7d8 = *(undefined4 *)(DAT_ffffffff82ac77b8 + 0x158 + uVar15 * 4);
        local_7e0 = *(undefined8 *)(DAT_ffffffff82ac77b8 + 0x128 + uVar15 * 8);
        local_7f0 = *(undefined8 *)(DAT_ffffffff82ac77b8 + 0x90);
        local_7d4 = *(undefined4 *)(DAT_ffffffff82ac77b8 + 0x158 + uVar15 * 4);
        *(byte *)(param_3 + 0x18) = (byte)DAT_ffffffff82ac8508;
        mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
        iVar10 = FUN_ffffffff804e3e00
                           (*(undefined4 *)param_3,&local_910,local_978,local_990,&local_a08,
                            &local_a80,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
        if (iVar10 < 0) {
          printf("[KE]%s::%d ERROR: ","luke_ioctl",0xeac);
          printf(" getframe = %x handle =%x\n",iVar10,*(undefined4 *)param_3);
          goto switchD_ffffffff80cd700a_caseD_c0088e09;
        }
        mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
        if (DAT_ffffffff82ac850f == '\x01') {
          local_828 = 0xffffffffffffffff;
          goto LAB_ffffffff80cd8c46;
        }
        if (DAT_ffffffff82ac851c == 0) {
          uVar12 = DAT_ffffffff82ac8520;
          if ((DAT_ffffffff82ac8520 == 0) || (DAT_ffffffff82ac8528 == 0)) {
            if ((DAT_ffffffff82ac8524 != 0) && (DAT_ffffffff82ac852c != 0))
            goto LAB_ffffffff80cd8c40;
            if (DAT_ffffffff82ac83d8 != 0) {
              if ((int)local_828 == 1) {
                local_828 = CONCAT44(local_828._4_4_,4);
              }
              if (local_828._4_4_ == 1) {
                local_828 = CONCAT44(4,(int)local_828);
              }
            }
          }
          else {
            local_828 = CONCAT44(local_828._4_4_,DAT_ffffffff82ac8520);
            uVar9 = DAT_ffffffff82ac852c;
            if (DAT_ffffffff82ac8524 != 0) goto joined_r0xffffffff80cd8ef7;
          }
        }
        else {
          uVar12 = DAT_ffffffff82ac8524;
          uVar9 = DAT_ffffffff82ac8524;
          if (DAT_ffffffff82ac8520 != 0) {
            local_828 = CONCAT44(local_828._4_4_,DAT_ffffffff82ac8520);
          }
joined_r0xffffffff80cd8ef7:
          if (uVar9 != 0) {
LAB_ffffffff80cd8c40:
            local_828 = CONCAT44(uVar12,(int)local_828);
          }
        }
LAB_ffffffff80cd8c46:
        if (DAT_ffffffff82ac8440 == *(int *)(*(long *)(param_5 + 8) + 0xbc)) {
          local_748 = DAT_ffffffff82ac8438;
        }
        mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
        iVar11 = iVar10;
        if (*(long *)(param_3 + 4) != 0) {
          iVar10 = FUN_ffffffff80ba0d90(&local_910,*(long *)(param_3 + 4),0x208);
          iVar11 = 0;
          if (iVar10 != 0) {
            printf("[KE]%s::%d ERROR: ","luke_ioctl",0xee8);
            printf("copyout failed(%x)\n",iVar10);
            iVar11 = iVar10;
          }
        }
        if (*(long *)(param_3 + 8) != 0) {
          iVar11 = FUN_ffffffff80ba0d90(local_978,*(long *)(param_3 + 8),0x68);
          if (iVar11 == 0) {
            iVar11 = 0;
          }
          else {
            printf("[KE]%s::%d ERROR: ","luke_ioctl",0xeef);
            printf("copyout failed(%x)\n",iVar11);
          }
        }
        if (*(long *)(param_3 + 0xc) != 0) {
          iVar11 = FUN_ffffffff80ba0d90(local_990,*(long *)(param_3 + 0xc),0x18);
          if (iVar11 == 0) {
            iVar11 = 0;
          }
          else {
            printf("[KE]%s::%d ERROR: ","luke_ioctl",0xef6);
            printf("copyout failed(%x)\n",iVar11);
          }
        }
        if (*(long *)(param_3 + 0x10) != 0) {
          iVar11 = FUN_ffffffff80ba0d90(&local_a08,*(long *)(param_3 + 0x10),0x74);
          if (iVar11 == 0) {
            iVar11 = 0;
          }
          else {
            printf("[KE]%s::%d ERROR: ","luke_ioctl",0xefd);
            printf("copyout failed(%x)\n",iVar11);
          }
        }
        if (*(long *)(param_3 + 0x14) == 0) goto LAB_ffffffff80cd812a;
        iVar10 = FUN_ffffffff80ba0d90(&local_a80,*(long *)(param_3 + 0x14),0x74);
        if (iVar10 == 0) {
          iVar10 = 0;
          goto switchD_ffffffff80cd700a_caseD_c0088e09;
        }
        printf("[KE]%s::%d ERROR: ","luke_ioctl",0xf04);
        pcVar16 = "copyout failed(%x)\n";
        goto LAB_ffffffff80cd8119;
      }
      mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
      if ((piVar13 == (int *)0x0) || (piVar13[0x6c] == 1)) {
        mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
        printf("[KE]%s::%d ERROR: ","luke_ioctl",0xcc8);
        printf("camera: reg R/W busy\n");
        iVar10 = -0x7fd1fff4;
      }
      else {
        if ((byte)param_3[2] < 0xf) {
          if (param_2 == 0xc0468e02) {
            piVar13[0x6d] = 1;
          }
          else {
            piVar13[0x6d] = 0;
            memcpy(piVar13 + 0x6e,param_3 + 3,(byte)param_3[2]);
          }
          piVar13[0x67] = (uint)*param_3;
          piVar13[0x68] = (uint)param_3[1];
          piVar13[0x69] = (uint)(byte)param_3[2];
          piVar13[0x6c] = 1;
          mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
          iVar11 = FUN_ffffffff80ba0e60(piVar13 + 0x7e,"luke ctrl_xfer",0x412f8,1);
          mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
          if ((iVar11 == -1) || (iVar11 == 4)) {
            printf("[KE]%s::%d ERROR: ","luke_ioctl",0xcec);
LAB_ffffffff80cd84e9:
            printf("ctrl_xfer timeout = %d(0x%x)\n",iVar11,iVar11);
          }
          else {
            if (iVar11 == 0x23) {
              printf("[KE]%s::%d ERROR: ","luke_ioctl",0xce9);
              iVar11 = 0x23;
              goto LAB_ffffffff80cd84e9;
            }
            uVar15 = (ulong)piVar13[0x69];
            if (uVar15 != 0) {
              if (-1 < iVar11 && piVar13[0x6d] != 0) {
                memcpy(param_3 + 3,piVar13 + 0x6e);
                uVar15 = (ulong)(uint)piVar13[0x69];
              }
              *(byte *)((long)param_3 + 5) = (byte)uVar15;
            }
          }
          piVar13[0x6c] = 0;
          iVar11 = 0;
          goto LAB_ffffffff80cd878a;
        }
        mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
        printf("[KE]%s::%d ERROR: ","luke_ioctl",0xcd1);
        printf("camera: too many length = %d\n",(byte)param_3[2]);
        iVar10 = -0x7fd20000;
      }
    }
    goto switchD_ffffffff80cd700a_caseD_c0088e09;
  }
  if (param_2 < 0xc0048e27) {
    if (param_2 < 0x80048e2c) {
      if (param_2 != 0x40308e24) {
        if (param_2 == 0x40408e22) {
          param_3[0] = 0;
          param_3[1] = 0;
          param_3[2] = 0;
          param_3[3] = 0;
          iVar10 = thunk_FUN_ffffffff80811820(*(undefined8 *)(param_5 + 0x140));
          uStack_908 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
          if (iVar10 != 0) {
            *(byte *)param_3 = (byte)*param_3 | 1;
            uStack_908 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
          }
          goto LAB_ffffffff80cd812a;
        }
        goto switchD_ffffffff80cd700a_caseD_c0088e0b;
      }
      if (param_3 == (ushort *)0x0) {
        iVar10 = -0x7fd20000;
      }
      else {
        param_3[2] = 0;
        param_3[3] = 0;
        param_3[4] = 0;
        param_3[5] = 0;
        param_3[0] = 0;
        param_3[1] = 0;
        param_3[6] = 0;
        param_3[7] = 0;
        param_3[8] = 0;
        param_3[9] = 0;
        param_3[10] = 0;
        param_3[0xb] = 0;
        param_3[0xc] = 0;
        param_3[0xd] = 0;
        param_3[0xe] = 0;
        param_3[0xf] = 0;
        param_3[0x10] = 0;
        param_3[0x11] = 0;
        param_3[0x12] = 0;
        param_3[0x13] = 0;
        param_3[0x14] = 0;
        param_3[0x15] = 0;
        param_3[0x16] = 0;
        param_3[0x17] = 0;
      }
      goto switchD_ffffffff80cd700a_caseD_c0088e09;
    }
    if (param_2 == 0x80048e2c) {
      iVar11 = -0x7fd20000;
      uStack_908 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
      if (2 < (byte)*param_3) goto LAB_ffffffff80cd812a;
      local_910 = *(uint *)(*(long *)(param_5 + 8) + 0xbc);
      uStack_90c = 0;
      uStack_908._0_4_ = 0xffffffff;
      local_900 = 0xffffffff00000001;
      uStack_908._4_4_ = (uint)bVar18;
      local_8f8 = (uint)(byte)*param_3;
      mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
      iVar11 = FUN_ffffffff80da1af0(&local_910);
      if (iVar11 == 0) goto LAB_ffffffff80cd7ec6;
      FUN_ffffffff80ba0880();
      printf("[KE]%s::%d ERROR: ","luke_ioctl",0x112a);
      pcVar16 = "regist procMode failed(%x)\n";
      goto LAB_ffffffff80cd832d;
    }
    if (param_2 == 0x80088e25) {
      mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
      iVar11 = -0x7fd1fff0;
      iVar10 = -0x7fd1fff0;
      if (piVar13 != (int *)0x0) {
        if (((piVar13[0x18] == 0) && (piVar13[0x1a] == 0)) && (piVar13[0x19] == 0)) {
          if ((DAT_ffffffff82ac861c < 0x3c) || (iVar11 = 0, DAT_ffffffff82ac864c < 0x3c)) {
            mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
            iVar11 = FUN_ffffffff80cd6620(piVar13,1);
            mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
          }
          piVar13[0x56] = 1;
          piVar13[0x57] = 1;
          piVar13[0x58] = 1;
        }
        goto LAB_ffffffff80cd878a;
      }
LAB_ffffffff80cd877c:
      iVar11 = iVar10;
      goto LAB_ffffffff80cd878a;
    }
    if (param_2 != 0xc0048e23) goto switchD_ffffffff80cd700a_caseD_c0088e0b;
    mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
    if (((piVar13 == (int *)0x0) || (piVar13[0x18] != 0)) ||
       ((piVar13[0x1a] != 0 ||
        (((piVar13[0x19] != 0 || (piVar13[0x15] == 0)) || (*piVar13 == 1 && cVar1 == '\0'))))))
    goto LAB_ffffffff80cd75c2;
    iVar10 = 0;
    if (DAT_ffffffff82ac77b8 == 0) goto LAB_ffffffff80cd877c;
    iVar10 = *(int *)param_3;
    iVar17 = piVar13[0x45];
    iVar11 = 1;
    if (iVar17 == 0) {
      if (iVar10 != *(int *)(DAT_ffffffff82ac77b8 + 0x15c)) goto LAB_ffffffff80cd8ab8;
    }
    else if (iVar10 != *(int *)(DAT_ffffffff82ac77b8 + 0x158)) {
      if (iVar17 == 1) {
LAB_ffffffff80cd8ab8:
        iVar11 = 1;
        if (iVar10 != *(int *)(DAT_ffffffff82ac77b8 + 0x160)) {
LAB_ffffffff80cd8aca:
          iVar11 = 0;
        }
      }
      else if (iVar10 != *(int *)(DAT_ffffffff82ac77b8 + 0x15c)) {
        if (iVar17 != 2) goto LAB_ffffffff80cd8ab8;
        goto LAB_ffffffff80cd8aca;
      }
    }
LAB_ffffffff80cd878a:
    mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
    uStack_908 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
    goto LAB_ffffffff80cd812a;
  }
  switch(param_2) {
  case 0xc0088e08:
    lVar4 = *(long *)param_3;
    mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
    if (((piVar13 != (int *)0x0) && (piVar13[0x18] == 0)) &&
       ((piVar13[0x1a] == 0 && (piVar13[0x19] == 0)))) {
      memcpy(&local_910,&DAT_ffffffff82ac7820,0x2d8);
      mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
      if (2 < local_7c3) {
        local_7c3 = 2;
      }
      if (lVar4 == 0) {
LAB_ffffffff80cd883a:
        iVar11 = -1;
        goto LAB_ffffffff80cd812a;
      }
      iVar11 = FUN_ffffffff80ba0d90(&local_910,lVar4,0x2d8);
      if (iVar11 == 0) {
LAB_ffffffff80cd8832:
        iVar11 = 0;
        goto LAB_ffffffff80cd812a;
      }
      pcVar16 = "get_device_info";
      uVar14 = 0x945;
LAB_ffffffff80cd7f56:
      printf("[KE]%s::%d ERROR: ",pcVar16,uVar14);
      pcVar16 = "copyout failed(%x)\n";
LAB_ffffffff80cd832d:
      printf(pcVar16,iVar11);
      uStack_908 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
      goto LAB_ffffffff80cd812a;
    }
    goto LAB_ffffffff80cd7dbb;
  case 0xc0088e09:
    break;
  case 0xc0088e0a:
    FUN_ffffffff80ba0850();
    DAT_ffffffff82ac77c8 = (int)(char)(byte)*param_3;
    FUN_ffffffff80ba0880();
    break;
  case 0xc0088e0b:
  case 0xc0088e0c:
  case 0xc0088e0d:
  case 0xc0088e0e:
  case 0xc0088e0f:
  case 0xc0088e10:
  case 0xc0088e11:
  case 0xc0088e12:
  case 0xc0088e13:
  case 0xc0088e14:
  case 0xc0088e15:
  case 0xc0088e16:
  case 0xc0088e18:
  case 0xc0088e19:
  case 0xc0088e1a:
  case 0xc0088e1b:
  case 0xc0088e1c:
  case 0xc0088e1d:
  case 0xc0088e1e:
  case 0xc0088e1f:
  case 0xc0088e22:
  case 0xc0088e23:
  case 0xc0088e24:
  case 0xc0088e25:
  case 0xc0088e26:
  case 0xc0088e27:
  case 0xc0088e2b:
  case 0xc0088e2c:
  case 0xc0088e2d:
switchD_ffffffff80cd700a_caseD_c0088e0b:
    printf("camera_ioctl: unknown cmd=%ld(%lx)\n",param_2,param_2);
    iVar10 = 0x16;
    break;
  case 0xc0088e17:
    mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
    if ((((piVar13 == (int *)0x0) || (piVar13[0x18] != 0)) || (piVar13[0x1a] != 0)) ||
       ((piVar13[0x19] != 0 || (piVar13[0x15] == 0)))) goto LAB_ffffffff80cd7dbb;
    iVar11 = *piVar13;
    mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
    iVar10 = -0x7fd1fff0;
    if (cVar1 != '\0') {
      iVar10 = 0;
    }
    if (iVar11 != 1) {
      iVar10 = 0;
    }
    break;
  case 0xc0088e20:
    lVar4 = *(long *)param_3;
    mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
    if (((piVar13 != (int *)0x0) && (piVar13[0x18] == 0)) &&
       ((piVar13[0x1a] == 0 && (piVar13[0x19] == 0)))) {
      mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
      iVar10 = FUN_ffffffff80ba0d40(lVar4 + 0x158,&local_910,0x180);
      if (iVar10 != 0) {
        pcVar16 = "set_device_info";
        uVar14 = 0x8d3;
        goto LAB_ffffffff80cd810b;
      }
      if ((int)local_900 == 0xffff) {
        local_900 = local_900 & 0xffffffff00000000;
      }
      else {
        FUN_ffffffff80ba0850();
        local_910 = DAT_ffffffff82ac7978 + 1;
        FUN_ffffffff80ba0880();
      }
      iVar11 = sceRegMgrSetBin_ba0fa0(&local_910,0x180);
      if (iVar11 == 0) {
        iVar11 = 0;
        if (lVar4 != 0) {
          FUN_ffffffff80ba0850();
          memcpy(&DAT_ffffffff82ac7978,&local_910,0x180);
          FUN_ffffffff80ba0880();
        }
        goto LAB_ffffffff80cd812a;
      }
      pcVar16 = "utilSetRegistry failed(%x)\n";
      goto LAB_ffffffff80cd832d;
    }
    goto LAB_ffffffff80cd7dbb;
  case 0xc0088e21:
    FUN_ffffffff80ba0850();
    iVar11 = FUN_ffffffff804e52e0
                       (*(undefined4 *)param_3,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
    iVar10 = DAT_ffffffff82ac85b0;
    if (DAT_ffffffff82ac85b0 == 0) {
      iVar10 = DAT_ffffffff82ac85a0;
    }
    if (DAT_ffffffff82ac851c == 0) {
      DAT_ffffffff82ac85a4 = 0;
      DAT_ffffffff82ac85a0 = iVar10;
    }
    else {
      DAT_ffffffff82ac85b4 = 0;
      DAT_ffffffff82ac85b0 = iVar10;
    }
    DAT_ffffffff82ac851c = 3;
    FUN_ffffffff80ba0880();
    goto LAB_ffffffff80cd812a;
  case 0xc0088e28:
    iVar10 = *(int *)(param_3 + 2);
    uVar2 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
    FUN_ffffffff80ba0850();
    DAT_ffffffff82ac77d0 = DAT_ffffffff82ac77d0 | (uint)(iVar10 == 1) * 4 + 4;
    DAT_ffffffff82ac780c = uVar2;
    DAT_ffffffff82ac7810 = iVar10;
    FUN_ffffffff809057e0();
    FUN_ffffffff80ba0880();
    goto LAB_ffffffff80cd812a;
  case 0xc0088e29:
    lVar4 = *(long *)param_3;
    mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
    if ((((piVar13 != (int *)0x0) && (piVar13[0x18] == 0)) && (piVar13[0x1a] == 0)) &&
       ((piVar13[0x19] == 0 && (*piVar13 == 1)))) {
      memcpy(&local_910,&DAT_ffffffff82ac7af8,0x8d8);
      mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
      if (2 < local_8c4._1_1_) {
        local_8c4._0_2_ = CONCAT11(2,(undefined1)local_8c4);
      }
      if (lVar4 == 0) goto LAB_ffffffff80cd883a;
      iVar11 = FUN_ffffffff80ba0d90(&local_910,lVar4,0x8d8);
      if (iVar11 == 0) goto LAB_ffffffff80cd8832;
      pcVar16 = "get_device_info_for_eve";
      uVar14 = 0x991;
      goto LAB_ffffffff80cd7f56;
    }
    goto LAB_ffffffff80cd7dbb;
  case 0xc0088e2a:
    iVar11 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
    if (iVar11 == 0) {
      iVar11 = -0x7fd1ffef;
    }
    else {
      iVar11 = set_device_info_for_eve(piVar13,*(undefined8 *)param_3);
    }
    goto LAB_ffffffff80cd812a;
  case 0xc0088e2e:
    lVar4 = *(long *)param_3;
    mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
    if (((piVar13 != (int *)0x0) && (piVar13[0x18] == 0)) &&
       ((piVar13[0x1a] == 0 && ((piVar13[0x19] == 0 && (*piVar13 == 0)))))) {
      memcpy(&local_910,&DAT_ffffffff82ac7820,0x2d8);
      mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
      if (2 < local_7c3) {
        local_7c3 = 2;
      }
      if (lVar4 == 0) goto LAB_ffffffff80cd883a;
      iVar11 = FUN_ffffffff80ba0d90(&local_910,lVar4,0x2d8);
      if (iVar11 == 0) goto LAB_ffffffff80cd8832;
      pcVar16 = "get_device_info_with_cam_type_check";
      uVar14 = 0x96b;
      goto LAB_ffffffff80cd7f56;
    }
LAB_ffffffff80cd7dbb:
    mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
    iVar10 = -0x7fd1fff0;
    break;
  default:
    if (param_2 == 0xc0048e27) {
      uVar2 = *(undefined4 *)param_3;
      uVar3 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
      FUN_ffffffff80ba0850();
      _DAT_ffffffff82ac7804 = CONCAT44(uVar2,uVar3);
      FUN_ffffffff80ba0880();
      uStack_908 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
      goto LAB_ffffffff80cd812a;
    }
    if (param_2 != 0xc00c8e2d) goto switchD_ffffffff80cd700a_caseD_c0088e0b;
    mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
    *(undefined4 *)param_3 = *(undefined4 *)(DAT_ffffffff82ac77b8 + 0x118);
    *(undefined4 *)(param_3 + 2) = *(undefined4 *)(DAT_ffffffff82ac77b8 + 0x11c);
    *(undefined4 *)(param_3 + 4) = *(undefined4 *)(DAT_ffffffff82ac77b8 + 0x120);
LAB_ffffffff80cd75c2:
    mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
    iVar10 = 0;
  }
switchD_ffffffff80cd700a_caseD_c0088e09:
  iVar11 = iVar10;
  uStack_908 = (undefined8 *)CONCAT44(uStack_908._4_4_,(undefined4)uStack_908);
LAB_ffffffff80cd812a:
  *(long *)(param_5 + 0x408) = (long)iVar11;
  mtx_lock_flags(&DAT_ffffffff82ac7788,0,0,0);
  if (piVar13 != (int *)0x0) {
    piVar13[0x16] = piVar13[0x16] + -1;
  }
  mtx_unlock_flags(&DAT_ffffffff82ac7788,0,0,0);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return 0;
}

