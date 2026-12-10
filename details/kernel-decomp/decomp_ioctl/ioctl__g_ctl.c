// ioctl__g_ctl @ ffffffff80ec2be0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: g_ctl_ioctl (cdevsw) */

int ioctl__g_ctl(undefined8 param_1,long param_2,int *param_3)

{
  undefined4 *puVar1;
  byte *pbVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  uint *__ptr;
  long lVar7;
  undefined8 uVar8;
  long lVar9;
  void *pvVar10;
  uint uVar11;
  undefined *puVar12;
  char *pcVar13;
  undefined *puVar14;
  ulong uVar15;
  size_t __size;
  uint *puVar16;
  undefined8 *puVar17;
  uint uVar18;
  ulong uVar19;
  undefined8 *in_GS_OFFSET;
  bool bVar20;
  
  iVar4 = -3;
  if ((param_2 == 0x80404702) && (iVar4 = 0x16, param_3 != (int *)0x0)) {
    param_3[0xc] = 0;
    if (1 < (uint)param_3[6]) {
      iVar3 = FUN_ffffffff80743040(*(undefined8 *)(param_3 + 8),param_3[6],2);
      iVar4 = 0x16;
      if (iVar3 != 0) {
        uVar6 = sbuf_new(0,0,0);
        *(undefined8 *)(param_3 + 0xe) = uVar6;
        if (*param_3 == 2) {
          uVar11 = param_3[2];
          uVar6 = *(undefined8 *)(param_3 + 4);
          __ptr = malloc((ulong)uVar11 * 0x30);
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          iVar4 = copyin(uVar6,__ptr,(ulong)uVar11 * 0x30);
          param_3[0xc] = iVar4;
          if (iVar4 == 0) {
            uVar11 = param_3[2];
            if ((ulong)uVar11 != 0) {
              lVar7 = 0;
              do {
                pbVar2 = (byte *)((long)__ptr + lVar7 + 0x18);
                *pbVar2 = *pbVar2 & 199;
                *(undefined8 *)((long)__ptr + lVar7 + 0x28) = 0;
                lVar7 = lVar7 + 0x30;
              } while ((ulong)uVar11 * 0x30 != lVar7);
              uVar19 = 0;
              puVar16 = __ptr;
              do {
                uVar15 = (ulong)*puVar16;
                if (*puVar16 - 0x40 < 0xffffffc1) {
                  gctl_error(param_3,"wrong param name length %d: %d",uVar19,uVar15);
                  break;
                }
                uVar6 = *(undefined8 *)(puVar16 + 2);
                pvVar10 = malloc(uVar15);
                copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
                iVar4 = copyin(uVar6,pvVar10,uVar15);
                param_3[0xc] = iVar4;
                if (iVar4 != 0) {
LAB_ffffffff80ec31ae:
                  free(pvVar10);
                  break;
                }
                if (*(char *)((long)pvVar10 + (ulong)(*puVar16 - 1)) != '\0') {
                  pcVar13 = "unterminated param name";
LAB_ffffffff80ec31a4:
                  gctl_error(param_3,pcVar13);
                  goto LAB_ffffffff80ec31ae;
                }
                *(void **)(puVar16 + 2) = pvVar10;
                *(byte *)(puVar16 + 6) = (byte)puVar16[6] | 8;
                __size = (size_t)(int)puVar16[7];
                if ((long)__size < 1) {
                  pcVar13 = "negative param length";
                  goto LAB_ffffffff80ec2cd1;
                }
                uVar6 = *(undefined8 *)(puVar16 + 8);
                pvVar10 = malloc(__size);
                copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
                iVar4 = copyin(uVar6,pvVar10,__size);
                param_3[0xc] = iVar4;
                if (iVar4 != 0) goto LAB_ffffffff80ec31ae;
                if (((puVar16[6] & 4) != 0) &&
                   (*(char *)((long)pvVar10 + (long)(int)(puVar16[7] - 1)) != '\0')) {
                  pcVar13 = "unterminated param value";
                  goto LAB_ffffffff80ec31a4;
                }
                *(void **)(puVar16 + 10) = pvVar10;
                puVar16[6] = puVar16[6] | 0x10;
                puVar16 = puVar16 + 0xc;
                uVar19 = uVar19 + 1;
              } while (uVar19 < (uint)param_3[2]);
            }
          }
          else {
            free(__ptr);
            pcVar13 = "bad control request";
            __ptr = (uint *)0x0;
LAB_ffffffff80ec2cd1:
            gctl_error(param_3,pcVar13);
          }
          *(uint **)(param_3 + 4) = __ptr;
          if ((DAT_ffffffff8373b398 & 0x80) != 0) {
            printf("Dump of gctl request at %p:\n",param_3);
            if (0 < param_3[0xc]) {
              printf("  nerror:\t%d\n");
              lVar7 = sbuf_len(*(undefined8 *)(param_3 + 0xe));
              if (0 < lVar7) {
                uVar6 = sbuf_data(*(undefined8 *)(param_3 + 0xe));
                printf(&UNK_ffffffff814f1684,uVar6);
              }
            }
            if ((*(long *)(param_3 + 4) != 0) && (param_3[2] != 0)) {
              uVar19 = 0;
              do {
                puVar1 = (undefined4 *)(*(long *)(param_3 + 4) + uVar19 * 0x30);
                if ((*(byte *)(*(long *)(param_3 + 4) + 0x18 + uVar19 * 0x30) & 8) == 0) {
                  printf(&UNK_ffffffff81526573,*puVar1,*(undefined8 *)(puVar1 + 2));
                }
                else {
                  printf(&UNK_ffffffff815117fd,*(undefined8 *)(puVar1 + 2));
                }
                puVar14 = &DAT_ffffffff8150a472;
                puVar12 = &DAT_ffffffff81572276;
                if ((puVar1[6] & 1) == 0) {
                  puVar14 = &DAT_ffffffff814e7c14;
                }
                if ((puVar1[6] & 2) == 0) {
                  puVar12 = &DAT_ffffffff814e7c14;
                }
                printf(" [%s%s%d] = ",puVar14,puVar12,puVar1[7]);
                if ((puVar1[6] & 0x10) == 0) {
                  uVar6 = *(undefined8 *)(puVar1 + 8);
                  puVar12 = &UNK_ffffffff815ce993;
LAB_ffffffff80ec2d66:
                  printf(puVar12,uVar6);
                }
                else {
                  if ((puVar1[6] & 4) != 0) {
                    uVar6 = *(undefined8 *)(puVar1 + 10);
                    puVar12 = &DAT_ffffffff81553708;
                    goto LAB_ffffffff80ec2d66;
                  }
                  if ((int)puVar1[7] < 1) {
                    uVar6 = *(undefined8 *)(puVar1 + 10);
                    puVar12 = &UNK_ffffffff814f1693;
                    goto LAB_ffffffff80ec2d66;
                  }
                  uVar15 = 0;
                  do {
                    printf(" %02x",*(undefined1 *)(*(long *)(puVar1 + 10) + uVar15));
                    if ((long)(int)puVar1[7] <= (long)(uVar15 + 1)) break;
                    bVar20 = uVar15 < 0x1ff;
                    uVar15 = uVar15 + 1;
                  } while (bVar20);
                }
                printf(&DAT_ffffffff8156fff9);
                uVar19 = uVar19 + 1;
              } while (uVar19 < (uint)param_3[2]);
            }
          }
          if (((param_3[0xc] == 0) &&
              (g_waitfor_event(&UNK_ffffffff804747b0,param_3,2,0), param_3[0xc] == 0)) &&
             (uVar11 = param_3[2], uVar11 != 0)) {
            uVar18 = 0;
            puVar17 = (undefined8 *)(*(long *)(param_3 + 4) + 0x28);
            do {
              if ((*(byte *)(puVar17 + -2) & 0x20) != 0) {
                uVar6 = puVar17[-1];
                uVar8 = *puVar17;
                iVar4 = *(int *)((long)puVar17 + -0xc);
                copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
                iVar4 = copyout(uVar8,uVar6,(long)iVar4);
                if (iVar4 != 0) {
                  param_3[0xc] = iVar4;
                  break;
                }
                uVar11 = param_3[2];
              }
              uVar18 = uVar18 + 1;
              puVar17 = puVar17 + 6;
            } while (uVar18 < uVar11);
          }
        }
        else {
          gctl_error(param_3,"kernel and libgeom version mismatch.");
          param_3[4] = 0;
          param_3[5] = 0;
        }
        iVar4 = sbuf_done(*(undefined8 *)(param_3 + 0xe));
        if (iVar4 != 0) {
          uVar8 = sbuf_data(*(undefined8 *)(param_3 + 0xe));
          uVar6 = *(undefined8 *)(param_3 + 8);
          iVar4 = param_3[6];
          iVar5 = sbuf_len(*(undefined8 *)(param_3 + 0xe));
          iVar3 = iVar5 + 1;
          if (iVar4 < iVar5 + 1) {
            iVar3 = iVar4;
          }
          copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
          copyout(uVar8,uVar6,(long)iVar3);
        }
        iVar4 = param_3[0xc];
        sbuf_delete(*(undefined8 *)(param_3 + 0xe));
        pvVar10 = *(void **)(param_3 + 4);
        if (pvVar10 != (void *)0x0) {
          if (param_3[2] != 0) {
            lVar7 = 0;
            uVar19 = 0;
            do {
              lVar9 = *(long *)(param_3 + 4);
              uVar11 = *(uint *)(lVar9 + 0x18 + lVar7);
              if ((uVar11 & 8) != 0) {
                free(*(void **)(lVar9 + 8 + lVar7));
                lVar9 = *(long *)(param_3 + 4);
                uVar11 = *(uint *)(lVar9 + 0x18 + lVar7);
              }
              if (((uVar11 & 0x10) != 0) && (0 < *(int *)(lVar9 + 0x1c + lVar7))) {
                free(*(void **)(lVar9 + 0x28 + lVar7));
              }
              uVar19 = uVar19 + 1;
              lVar7 = lVar7 + 0x30;
            } while (uVar19 < (uint)param_3[2]);
            pvVar10 = *(void **)(param_3 + 4);
          }
          free(pvVar10);
        }
      }
    }
  }
  return iVar4;
}

