// ioctl__bdemu @ ffffffff804abd90  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg | other evidence: bdemu_ioctl (cdevsw) */

int ioctl__bdemu(undefined8 param_1,undefined8 param_2,int *param_3)

{
  undefined4 *puVar1;
  undefined4 *puVar2;
  long *plVar3;
  code *pcVar4;
  bool bVar5;
  bool bVar6;
  bool bVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  long lVar12;
  int *piVar13;
  undefined8 uVar14;
  long lVar15;
  long lVar16;
  void *pvVar17;
  long lVar18;
  long *plVar19;
  uint uVar20;
  long *plVar21;
  long *plVar22;
  ulong uVar23;
  ulong uVar24;
  long lVar25;
  undefined8 *puVar26;
  undefined8 *puVar27;
  ulong uVar28;
  long lVar29;
  ulong uVar30;
  undefined1 *puVar31;
  int *piVar32;
  long local_1a0;
  ulong local_198;
  void *local_160;
  undefined1 local_158 [32];
  undefined1 local_138 [4];
  uint local_134;
  uint local_128;
  uint local_124;
  uint local_11c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff82f98750,0,0,0);
  *(undefined1 *)((long)param_3 + 0x437) = 0;
  iVar10 = 0x16;
  if (*param_3 != 0) goto LAB_ffffffff804abddd;
  switch(param_2) {
  case 0xc4386d00:
    if (param_3[2] == -1) {
      iVar10 = alloc_unr(DAT_ffffffff82f98770);
    }
    else {
      iVar10 = FUN_ffffffff80c22830();
    }
    if (iVar10 == -1) {
      iVar10 = 0x10;
      break;
    }
    sx_xlock(&DAT_ffffffff8373b368,0,0,0);
    lVar12 = g_new_geomf(&PTR_s_BDEMU_ffffffff81cd3418,"bdemu%d",iVar10);
    piVar13 = malloc(0x180);
    *(int **)(lVar12 + 0xa0) = piVar13;
    *(long *)(piVar13 + 0x22) = lVar12;
    *piVar13 = iVar10;
    piVar13[0x4e] = 2200000;
    piVar13[0x4f] = 0;
    sx_xunlock(&DAT_ffffffff8373b368,0,0);
    bioq_init(piVar13 + 6);
    _mtx_init(piVar13 + 0x14,"bdemu bio queue",0,0);
    _mtx_init(piVar13 + 0x36,"bdemu cam",0,0);
    piVar13[0x28] = 0;
    piVar13[0x29] = 0;
    *(int **)(piVar13 + 0x2a) = piVar13 + 0x28;
    *(int **)(piVar13 + 2) = DAT_ffffffff82f98748;
    if (DAT_ffffffff82f98748 != (int *)0x0) {
      *(int **)(DAT_ffffffff82f98748 + 4) = piVar13 + 2;
    }
    DAT_ffffffff82f98748 = piVar13;
    *(int ***)(piVar13 + 4) = &DAT_ffffffff82f98748;
    piVar13 = *(int **)(lVar12 + 0xa0);
    piVar13[0x17] = 1;
    uVar20 = param_3[1];
    if (((uVar20 & 3) != 0) && (piVar13[0x17] = uVar20 >> 1 & 1, (uVar20 >> 1 & 1) == 0)) {
      *(byte *)(piVar13 + 0x3b) = *(byte *)(piVar13 + 0x3b) | 1;
      snprintf(local_138,0x45,"cdev=cd%d",*piVar13 + 1);
      devctl_notify(&DAT_ffffffff81530def,"SCSI_CD","MEDIA_EVENT",local_138);
    }
    if ((uVar20 & 4) != 0) {
      piVar13[0x3e] = 1;
    }
    if ((uVar20 & 8) != 0) {
      piVar13[0x3e] = 0;
    }
    piVar13[0x4e] = 2200000;
    piVar13[0x4f] = 0;
    iVar10 = 0x2d;
    if (param_3[4] + 1U < 6) {
      *(undefined **)(piVar13 + 0x26) = (&PTR_LAB_ffffffff810937c0)[param_3[4] + 1U];
      puVar1 = *(undefined4 **)(lVar12 + 0xa0);
      puVar1[0x16] = param_3[4];
      sx_xlock(&DAT_ffffffff8373b368,0,0,0);
      puVar2 = *(undefined4 **)(lVar12 + 0xa0);
      piVar32 = param_3 + 0xe;
      uVar14 = strlen("/dev/");
      iVar10 = strncmp(piVar32,"/dev/",uVar14);
      if (iVar10 == 0) {
        lVar15 = strlen("/dev/");
        piVar32 = (int *)((long)piVar32 + lVar15);
      }
      lVar15 = FUN_ffffffff80a0de30(piVar32);
      iVar10 = 0x16;
      if (lVar15 != 0) {
        lVar16 = g_new_consumer(lVar12);
        iVar8 = g_attach(lVar16,lVar15);
        if (iVar8 == 0) {
          *(long *)(puVar2 + 0x3c) = lVar16;
          iVar8 = g_access(lVar16,1,0,0);
          if (iVar8 == 0) {
            uVar20 = *(uint *)(*(long *)(lVar16 + 0x18) + 0x50);
            uVar28 = (ulong)uVar20;
            uVar23 = *(ulong *)(*(long *)(lVar16 + 0x18) + 0x48);
            uVar30 = uVar28 + 0x100;
            if (uVar30 <= uVar23) {
              if (uVar20 != 0x200) {
                printf("%s %d : sectorsize is NOT 512 bytes. %u\n","compiso_construct_metadata",
                       0x145,uVar20);
              }
              lVar15 = g_alloc_bio();
              pvVar17 = malloc(0x20000);
              *(void **)(lVar15 + 0x30) = pvVar17;
              lVar25 = *(long *)(*(long *)(lVar16 + 0x18) + 0x48) - uVar30;
              bVar6 = false;
              do {
                uVar23 = uVar30;
                if (lVar25 == 0) {
                  uVar23 = 0x100;
                }
                uVar11 = compiso_read_raw(lVar16,lVar25,uVar23,lVar15);
                if (uVar11 != 0) {
                  printf("%s: failed to read anchor from offset %zd\n","compiso_construct_metadata",
                         lVar25);
                  break;
                }
                if (lVar25 == 0) {
                  puVar31 = (undefined1 *)(*(long *)(lVar15 + 0x30) - *(long *)(lVar15 + 0x20));
                  memcpy(local_138,puVar31,0x100);
                  iVar10 = memcmp(local_138,&DAT_ffffffff815f3764,4);
                  lVar29 = 0;
                  uVar23 = 0;
                  lVar25 = 0;
                  if (iVar10 != 0) goto LAB_ffffffff804ac3c1;
LAB_ffffffff804ac4ea:
                  printf("%s: found CISO magic 0x%zx/0x%zx [%02x %02x %02x %02x]\n",
                         "compiso_construct_metadata",lVar29,
                         *(undefined8 *)(*(long *)(lVar16 + 0x18) + 0x48),*puVar31,puVar31[1],
                         puVar31[2],puVar31[3]);
                  if ((local_134 >> 0x18 | (local_134 & 0xff0000) >> 8 | (local_134 & 0xff00) << 8 |
                      local_134 << 0x18) == 1) {
                    uVar11 = local_128 >> 0x18 | (local_128 & 0xff0000) >> 8 |
                             (local_128 & 0xff00) << 8 | local_128 << 0x18;
                    if (uVar11 < 0x1001) {
                      uVar9 = local_11c >> 0x18 | (local_11c & 0xff0000) >> 8 |
                              (local_11c & 0xff00) << 8 | local_11c << 0x18;
                      uVar24 = (ulong)uVar9;
                      if ((ulong)(uVar11 << 5) + 0x100 +
                          (ulong)(local_124 >> 0x18 | (local_124 & 0xff0000) >> 8 |
                                  (local_124 & 0xff00) << 8 | local_124 << 0x18) <= uVar24) {
                        if (lVar29 == 0) {
                          lVar25 = uVar24 - 0x100;
                          bVar6 = true;
                          local_1a0 = 0;
                          uVar11 = 0;
                        }
                        else {
                          lVar25 = *(long *)(*(long *)(lVar16 + 0x18) + 0x48);
                          if (lVar25 < (long)uVar24) {
                            local_1a0 = 0;
                            printf("%s %d : mediasize can be invalid. %ld %d\n",
                                   "compiso_construct_metadata",0x1b2,lVar25,uVar9);
                            uVar11 = 0x16;
                            lVar25 = 0;
                            bVar6 = false;
                          }
                          else {
                            uVar11 = 0;
                            lVar25 = lVar25 - (uVar23 + uVar24);
                            bVar6 = true;
                            local_1a0 = lVar25;
                          }
                        }
                        printf("%s: using CISO anchor @ 0x%zx, RI offset=0x%zx, size=0x%x\n",
                               "compiso_construct_metadata",lVar29,local_1a0,
                               local_11c >> 0x18 | (local_11c & 0xff0000) >> 8 |
                               (local_11c & 0xff00) << 8 | local_11c << 0x18);
                        local_160 = malloc((ulong)(local_128 >> 0x18 | (local_128 & 0xff0000) >> 8 |
                                                   (local_128 & 0xff00) << 8 | local_128 << 0x18) *
                                           0x38 + 0x108);
                        if ((bVar6) &&
                           (uVar11 = compiso_read_raw(lVar16,lVar25,0x100,lVar15), uVar11 == 0)) {
                          iVar10 = memcmp((lVar25 - *(long *)(lVar15 + 0x20)) +
                                          *(long *)(lVar15 + 0x30),local_138,0x100);
                          if (iVar10 == 0) {
                            memcpy(local_160,local_138,0x100);
                            uVar20 = *(uint *)((long)local_160 + 4);
                            *(uint *)((long)local_160 + 4) =
                                 uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8
                                 | uVar20 << 0x18;
                            uVar30 = *(ulong *)((long)local_160 + 8);
                            *(ulong *)((long)local_160 + 8) =
                                 uVar30 >> 0x38 | (uVar30 & 0xff000000000000) >> 0x28 |
                                 (uVar30 & 0xff0000000000) >> 0x18 | (uVar30 & 0xff00000000) >> 8 |
                                 (uVar30 & 0xff000000) << 8 | (uVar30 & 0xff0000) << 0x18 |
                                 (uVar30 & 0xff00) << 0x28 | uVar30 << 0x38;
                            uVar20 = *(uint *)((long)local_160 + 0x10);
                            *(uint *)((long)local_160 + 0x10) =
                                 uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8
                                 | uVar20 << 0x18;
                            uVar20 = *(uint *)((long)local_160 + 0x14);
                            uVar9 = uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 |
                                    (uVar20 & 0xff00) << 8 | uVar20 << 0x18;
                            *(uint *)((long)local_160 + 0x14) = uVar9;
                            uVar20 = *(uint *)((long)local_160 + 0x18);
                            uVar11 = uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 |
                                     (uVar20 & 0xff00) << 8 | uVar20 << 0x18;
                            *(uint *)((long)local_160 + 0x18) = uVar11;
                            uVar30 = (ulong)(uVar11 + uVar9);
                            uVar20 = *(uint *)((long)local_160 + 0x1c);
                            *(uint *)((long)local_160 + 0x1c) =
                                 uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8
                                 | uVar20 << 0x18;
                            *(undefined8 *)((long)local_160 + 0x100) = 0;
                            printf("%s: reading EI [0x%x@0x%x], n=%d\n","compiso_construct_metadata"
                                   ,uVar11,uVar9);
                            if (uVar11 + uVar9 <= uVar9) goto LAB_ffffffff804ad14b;
                            local_198 = (ulong)uVar9;
                            printf("%s: InfoExtent[] from(0x%zx+0x%zx) size=0x%zx\n",
                                   "compiso_construct_metadata",local_1a0,local_198,
                                   uVar30 - local_198);
                            lVar25 = local_1a0 + local_198;
                            uVar11 = compiso_read_raw(lVar16,lVar25,uVar30 - local_198,lVar15);
                            if (uVar11 != 0) goto LAB_ffffffff804acbf9;
                            uVar20 = 0;
                            goto LAB_ffffffff804accfa;
                          }
                          printf("%s: header-footer mismatch [0x%zx:0x%zx]\n",
                                 "compiso_construct_metadata",lVar29,lVar25);
                          uVar11 = 0x4f;
                        }
                        printf("%s: Failed to construct CISO metadata. %d\n",
                               "compiso_construct_metadata",uVar11);
                        if (local_160 != (void *)0x0) goto LAB_ffffffff804ac98e;
                        goto LAB_ffffffff804ac9a1;
                      }
                      printf("%s: insufficient CISO ri_size %u for n=%u\n",
                             "compiso_construct_metadata");
                    }
                    else {
                      printf("%s: too large CISO n_ri_ext %u\n","compiso_construct_metadata",uVar11)
                      ;
                    }
                  }
                  else {
                    printf("%s: unexpected CISO version %u\n","compiso_construct_metadata");
                  }
                  uVar11 = 0x4f;
                  bVar6 = true;
                }
                else {
                  uVar23 = 0;
                  lVar29 = 0;
                  do {
                    puVar31 = (undefined1 *)
                              ((*(long *)(lVar15 + 0x30) - *(long *)(lVar15 + 0x20)) +
                               uVar28 + lVar25 + lVar29);
                    memcpy(local_138,puVar31,0x100);
                    iVar10 = memcmp(local_138,&DAT_ffffffff815f3764,4);
                    if (iVar10 == 0) {
                      lVar29 = (uVar28 + lVar25) - uVar23;
                      goto LAB_ffffffff804ac4ea;
                    }
                    uVar23 = uVar23 + 0x20;
                    lVar29 = lVar29 + -0x20;
                  } while (((uVar20 >> 5) + (uint)(uVar20 >> 5 == 0)) * 0x20 != uVar23);
                  lVar25 = (lVar25 + uVar28 + 0x20) - uVar23;
LAB_ffffffff804ac3c1:
                  lVar29 = lVar25;
                  bVar7 = bVar6;
                  if (lVar29 == 0 && bVar6) {
                    bVar7 = true;
                  }
                  uVar11 = 2;
                  bVar5 = lVar29 == 0 && bVar6;
                  bVar6 = bVar7;
                  if (bVar5) {
                    uVar11 = 0x4f;
                  }
                }
                lVar25 = 0;
              } while (lVar29 != 0);
              local_160 = (void *)0x0;
              printf("%s: Failed to construct CISO metadata. %d\n","compiso_construct_metadata",
                     uVar11);
              goto LAB_ffffffff804ac637;
            }
            printf("%s %d : Invalid mediasize. %ld %ld %d\n","compiso_construct_metadata",0x13e,
                   uVar23,0x100,uVar28);
            goto LAB_ffffffff804ac675;
          }
          *(undefined8 *)(puVar2 + 0x3c) = 0;
          goto LAB_ffffffff804ac69b;
        }
        goto LAB_ffffffff804ac6bc;
      }
      goto LAB_ffffffff804ac6ce;
    }
    goto LAB_ffffffff804ac6de;
  case 0xc4386d01:
    iVar10 = 2;
    if (DAT_ffffffff82f98748 != (int *)0x0) {
      piVar13 = DAT_ffffffff82f98748;
      do {
        if (*piVar13 == param_3[2]) {
          if (((piVar13[0x1d] == 0) || ((*(byte *)(piVar13 + 0x1e) & 0x20) != 0)) ||
             (iVar10 = 0x10, (*(byte *)(param_3 + 3) & 0x20) != 0)) {
            sx_xlock(&DAT_ffffffff8373b368,0,0,0);
            iVar10 = FUN_ffffffff804ad570(piVar13);
            goto LAB_ffffffff804ac6fb;
          }
          break;
        }
        piVar13 = *(int **)(piVar13 + 2);
      } while (piVar13 != (int *)0x0);
    }
    break;
  case 0xc4386d02:
switchD_ffffffff804abe35_caseD_c4386d02:
    iVar10 = 0;
    break;
  case 0xc4386d03:
    iVar10 = 2;
    if (DAT_ffffffff82f98748 != (int *)0x0) {
      iVar8 = param_3[2];
      piVar13 = DAT_ffffffff82f98748;
      do {
        if (*piVar13 == iVar8) {
          uVar20 = param_3[1];
          if ((uVar20 & 3) != 0) {
            uVar11 = piVar13[0x17];
            uVar9 = uVar20 >> 1 & 1;
            piVar13[0x17] = uVar9;
            if (uVar11 != uVar9) {
              piVar13[0x3b] = piVar13[0x3b] | uVar9 + 1;
              snprintf(local_138,0x45,"cdev=cd%d",iVar8 + 1);
              devctl_notify(&DAT_ffffffff81530def,"SCSI_CD","MEDIA_EVENT",local_138);
            }
          }
          if ((uVar20 & 4) != 0) {
            piVar13[0x3e] = 1;
          }
          if ((uVar20 & 8) != 0) {
            piVar13[0x3e] = 0;
          }
          goto switchD_ffffffff804abe35_caseD_c4386d02;
        }
        piVar13 = *(int **)(piVar13 + 2);
      } while (piVar13 != (int *)0x0);
    }
    break;
  default:
    iVar10 = -3;
  }
  goto LAB_ffffffff804abddd;
LAB_ffffffff804ad14b:
  uVar11 = 0;
  goto LAB_ffffffff804ac637;
LAB_ffffffff804accfa:
  do {
    lVar25 = lVar25 - *(long *)(lVar15 + 0x20);
    local_198 = (local_198 - lVar25) + *(long *)(lVar15 + 0x128);
    while (lVar25 < *(long *)(lVar15 + 0x128)) {
      lVar29 = *(long *)(lVar15 + 0x30);
      lVar18 = (long)(int)uVar20 * 0x38;
      uVar23 = *(ulong *)(lVar29 + lVar25);
      *(ulong *)((long)local_160 + lVar18 + 0x128) =
           uVar23 >> 0x38 | (uVar23 & 0xff000000000000) >> 0x28 | (uVar23 & 0xff0000000000) >> 0x18
           | (uVar23 & 0xff00000000) >> 8 | (uVar23 & 0xff000000) << 8 | (uVar23 & 0xff0000) << 0x18
           | (uVar23 & 0xff00) << 0x28 | uVar23 << 0x38;
      uVar23 = *(ulong *)(lVar29 + 8 + lVar25);
      uVar28 = uVar23 >> 0x38 | (uVar23 & 0xff000000000000) >> 0x28 |
               (uVar23 & 0xff0000000000) >> 0x18 | (uVar23 & 0xff00000000) >> 8 |
               (uVar23 & 0xff000000) << 8 | (uVar23 & 0xff0000) << 0x18 | (uVar23 & 0xff00) << 0x28
               | uVar23 << 0x38;
      *(ulong *)((long)local_160 + lVar18 + 0x130) = uVar28;
      uVar23 = *(ulong *)(lVar29 + 0x10 + lVar25);
      uVar23 = uVar23 >> 0x38 | (uVar23 & 0xff000000000000) >> 0x28 |
               (uVar23 & 0xff0000000000) >> 0x18 | (uVar23 & 0xff00000000) >> 8 |
               (uVar23 & 0xff000000) << 8 | (uVar23 & 0xff0000) << 0x18 | (uVar23 & 0xff00) << 0x28
               | uVar23 << 0x38;
      *(ulong *)((long)local_160 + lVar18 + 0x138) = uVar23;
      if (uVar23 != 0) {
        plVar19 = (long *)((long)local_160 + lVar18 + 0x108);
        if (*(undefined8 **)((long)local_160 + 0x100) == (undefined8 *)0x0) {
          plVar19[2] = 0;
          plVar19[1] = 0;
          *plVar19 = 0;
          *(undefined4 *)(plVar19 + 3) = 1;
          *(long **)((long)local_160 + 0x100) = plVar19;
        }
        else {
          puVar27 = *(undefined8 **)((long)local_160 + 0x100);
          do {
            while( true ) {
              puVar26 = puVar27;
              if (uVar23 + uVar28 <= (ulong)puVar26[5]) break;
              if (uVar28 < (ulong)(puVar26[5] + puVar26[6])) {
                printf(" %d@0x%zx (ciso=0x%zx, iso=0x%zx, size=0x%zx)\n",uVar20,
                       lVar25 + *(long *)(lVar15 + 0x20));
                printf(" collision (ciso=0x%zx, iso=0x%zx, size=0x%zx)\n",puVar26[4],puVar26[5],
                       puVar26[6]);
                uVar11 = 9;
                if ((*(uint *)((long)local_160 + 0x10) <= uVar20) ||
                   ((long)uVar30 <= (long)local_198)) goto LAB_ffffffff804acbf9;
                goto LAB_ffffffff804ad0c0;
              }
              puVar27 = (undefined8 *)puVar26[1];
              if ((undefined8 *)puVar26[1] == (undefined8 *)0x0) {
                plVar19[2] = (long)puVar26;
                plVar19[1] = 0;
                *plVar19 = 0;
                *(undefined4 *)(plVar19 + 3) = 1;
                puVar26[1] = plVar19;
                goto LAB_ffffffff804ace75;
              }
            }
            puVar27 = (undefined8 *)*puVar26;
          } while ((undefined8 *)*puVar26 != (undefined8 *)0x0);
          plVar19[2] = (long)puVar26;
          plVar19[1] = 0;
          *plVar19 = 0;
          *(undefined4 *)(plVar19 + 3) = 1;
          *puVar26 = plVar19;
        }
LAB_ffffffff804ace75:
        plVar21 = (long *)plVar19[2];
        while ((plVar21 != (long *)0x0 && ((int)plVar21[3] == 1))) {
          plVar3 = (long *)plVar21[2];
          plVar22 = (long *)*plVar3;
          if (plVar21 == plVar22) {
            plVar22 = (long *)plVar3[1];
            if ((plVar22 != (long *)0x0) && ((int)plVar22[3] == 1)) goto LAB_ffffffff804ace7a;
            plVar22 = (long *)plVar21[1];
            if (plVar22 == plVar19) {
              lVar29 = *plVar22;
              plVar21[1] = lVar29;
              if (lVar29 == 0) {
                plVar22[2] = (long)plVar3;
                puVar27 = (undefined8 *)plVar21[2];
LAB_ffffffff804acfe0:
                if (plVar21 == (long *)*puVar27) {
                  *puVar27 = plVar22;
                }
                else {
                  puVar27[1] = plVar22;
                }
              }
              else {
                *(long **)(lVar29 + 0x10) = plVar21;
                puVar27 = (undefined8 *)plVar21[2];
                plVar22[2] = (long)puVar27;
                if (puVar27 != (undefined8 *)0x0) goto LAB_ffffffff804acfe0;
                *(long **)((long)local_160 + 0x100) = plVar22;
              }
              *plVar22 = (long)plVar21;
              plVar21[2] = (long)plVar22;
              plVar22 = plVar21;
            }
            else {
              plVar22 = plVar19;
              plVar19 = plVar21;
            }
            *(undefined4 *)(plVar19 + 3) = 0;
            *(undefined4 *)(plVar3 + 3) = 1;
            lVar29 = *plVar3;
            lVar18 = *(long *)(lVar29 + 8);
            *plVar3 = lVar18;
            if (lVar18 != 0) {
              *(long **)(lVar18 + 0x10) = plVar3;
            }
            plVar19 = (long *)plVar3[2];
            *(long **)(lVar29 + 0x10) = plVar19;
            if (plVar19 == (long *)0x0) {
              *(long *)((long)local_160 + 0x100) = lVar29;
            }
            else if (plVar3 == (long *)*plVar19) {
              *plVar19 = lVar29;
            }
            else {
              plVar19[1] = lVar29;
            }
            *(long **)(lVar29 + 8) = plVar3;
            plVar3[2] = lVar29;
            plVar19 = plVar22;
          }
          else if ((plVar22 == (long *)0x0) || ((int)plVar22[3] != 1)) {
            plVar22 = (long *)*plVar21;
            if (plVar22 == plVar19) {
              lVar29 = plVar22[1];
              *plVar21 = lVar29;
              if (lVar29 == 0) {
                plVar22[2] = (long)plVar3;
                puVar27 = (undefined8 *)plVar21[2];
LAB_ffffffff804acf66:
                if (plVar21 == (long *)*puVar27) {
                  *puVar27 = plVar22;
                }
                else {
                  puVar27[1] = plVar22;
                }
              }
              else {
                *(long **)(lVar29 + 0x10) = plVar21;
                puVar27 = (undefined8 *)plVar21[2];
                plVar22[2] = (long)puVar27;
                if (puVar27 != (undefined8 *)0x0) goto LAB_ffffffff804acf66;
                *(long **)((long)local_160 + 0x100) = plVar22;
              }
              plVar22[1] = (long)plVar21;
              plVar21[2] = (long)plVar22;
              plVar22 = plVar21;
            }
            else {
              plVar22 = plVar19;
              plVar19 = plVar21;
            }
            *(undefined4 *)(plVar19 + 3) = 0;
            *(undefined4 *)(plVar3 + 3) = 1;
            plVar19 = (long *)plVar3[1];
            lVar29 = *plVar19;
            plVar3[1] = lVar29;
            if (lVar29 != 0) {
              *(long **)(lVar29 + 0x10) = plVar3;
            }
            puVar27 = (undefined8 *)plVar3[2];
            plVar19[2] = (long)puVar27;
            if (puVar27 == (undefined8 *)0x0) {
              *(long **)((long)local_160 + 0x100) = plVar19;
            }
            else if (plVar3 == (long *)*puVar27) {
              *puVar27 = plVar19;
            }
            else {
              puVar27[1] = plVar19;
            }
            *plVar19 = (long)plVar3;
            plVar3[2] = (long)plVar19;
            plVar19 = plVar22;
          }
          else {
LAB_ffffffff804ace7a:
            *(undefined4 *)(plVar22 + 3) = 0;
            *(undefined4 *)(plVar21 + 3) = 0;
            *(undefined4 *)(plVar3 + 3) = 1;
            plVar19 = plVar3;
          }
          plVar21 = (long *)plVar19[2];
        }
        *(undefined4 *)(*(long *)((long)local_160 + 0x100) + 0x18) = 0;
      }
      lVar25 = lVar25 + 0x20;
      uVar20 = uVar20 + 1;
      if (*(uint *)((long)local_160 + 0x10) <= uVar20) goto LAB_ffffffff804ad14b;
    }
    if ((*(uint *)((long)local_160 + 0x10) <= uVar20) || ((long)uVar30 <= (long)local_198))
    goto LAB_ffffffff804ad14b;
LAB_ffffffff804ad0c0:
    printf("%s: InfoExtent[] from(0x%zx+0x%zx) size=0x%zx\n","compiso_construct_metadata",local_1a0,
           local_198,uVar30 - local_198);
    lVar25 = local_198 + local_1a0;
    uVar11 = compiso_read_raw(lVar16,lVar25,uVar30 - local_198,lVar15);
  } while (uVar11 == 0);
LAB_ffffffff804acbf9:
  printf("%s: Failed to construct CISO metadata. %d\n","compiso_construct_metadata",uVar11);
LAB_ffffffff804ac98e:
  free(local_160);
LAB_ffffffff804ac9a1:
  local_160 = (void *)0x0;
LAB_ffffffff804ac637:
  iVar10 = 0x16;
  free(*(void **)(lVar15 + 0x30));
  g_destroy_bio(lVar15);
  *(void **)(puVar2 + 0x5e) = local_160;
  if ((uVar11 & 0xfffffffd) == 0) {
    g_access(lVar16,0xffffffff,0,0);
    puVar2[0x1e] = param_3[3] & 0x28;
    iVar8 = 0x2d;
    if ((param_3[4] != 0) || (iVar8 = bdemu_read_mdata_blk(puVar2,param_3), iVar8 != 0))
    goto LAB_ffffffff804ac69b;
    puVar2[0x3e] = param_3[5];
    if (*(long *)(puVar2 + 0x1a) == 0) goto LAB_ffffffff804ac6ce;
    snprintf(local_158,0x20,&DAT_ffffffff815c4c98,"SceBdemu",*puVar2);
    iVar8 = kproc_create(&LAB_ffffffff80469140,puVar2,puVar2 + 0x20,0,0,&DAT_ffffffff81526b42,
                         local_158);
    if (iVar8 != 0) {
      *(undefined8 *)(puVar2 + 0x20) = 0;
      goto LAB_ffffffff804ac69b;
    }
    lVar12 = g_new_providerf(lVar12,"bdemu%d",*puVar2);
    *(long *)(puVar2 + 0x24) = lVar12;
    *(undefined8 *)(lVar12 + 0x48) = *(undefined8 *)(puVar2 + 0x1a);
    *(undefined4 *)(lVar12 + 0x50) = puVar2[0x1c];
    g_error_provider(lVar12,0);
    sx_xunlock(&DAT_ffffffff8373b368,0,0);
    lVar12 = cam_simq_alloc(1);
    *(long *)(puVar1 + 0x2c) = lVar12;
    if (lVar12 == 0) {
LAB_ffffffff804acc2c:
      iVar10 = 0xc;
    }
    else {
      lVar12 = cam_sim_alloc(&LAB_ffffffff8046f3e0,&LAB_ffffffff80469138,"bdemu",puVar1,*puVar1,
                             puVar1 + 0x30,1,0,lVar12);
      *(long *)(puVar1 + 0x2e) = lVar12;
      if (lVar12 == 0) {
        cam_simq_free(*(undefined8 *)(puVar1 + 0x2c));
        goto LAB_ffffffff804acc2c;
      }
      puVar2 = puVar1 + 0x36;
      mtx_lock_flags(puVar2,0,0,0);
      iVar10 = xpt_bus_register(*(undefined8 *)(puVar1 + 0x2e),0,0);
      if (iVar10 == 0) {
        mtx_unlock_flags(puVar2,0,0,0);
        iVar10 = 0;
        param_3[5] = piVar13[0x3e];
        if (piVar13[0x17] != 0) {
          iVar10 = 0;
          *(byte *)(piVar13 + 0x3b) = *(byte *)(piVar13 + 0x3b) | 2;
          snprintf(local_138,0x45,"cdev=cd%d",*piVar13 + 1);
          devctl_notify(&DAT_ffffffff81530def,"SCSI_CD","MEDIA_EVENT",local_138);
        }
        goto LAB_ffffffff804abddd;
      }
      cam_sim_free(*(undefined8 *)(puVar1 + 0x2e),0);
      cam_simq_free(*(undefined8 *)(puVar1 + 0x2c));
      mtx_unlock_flags(puVar2,0,0,0);
      iVar10 = 0x16;
    }
  }
  else {
LAB_ffffffff804ac675:
    g_access(lVar16,0xffffffff,0,0);
    *(undefined8 *)(puVar2 + 0x3c) = 0;
    iVar8 = 0x4f;
LAB_ffffffff804ac69b:
    g_detach(lVar16);
    *(undefined8 *)(puVar2 + 0x3c) = 0;
LAB_ffffffff804ac6bc:
    g_destroy_consumer(lVar16);
    iVar10 = iVar8;
LAB_ffffffff804ac6ce:
    sx_xunlock(&DAT_ffffffff8373b368,0,0);
  }
LAB_ffffffff804ac6de:
  sx_xlock(&DAT_ffffffff8373b368,0,0,0);
  FUN_ffffffff804ad570(piVar13);
LAB_ffffffff804ac6fb:
  sx_xunlock(&DAT_ffffffff8373b368,0,0);
LAB_ffffffff804abddd:
  sx_xunlock(&DAT_ffffffff82f98750,0,0);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar10;
}

