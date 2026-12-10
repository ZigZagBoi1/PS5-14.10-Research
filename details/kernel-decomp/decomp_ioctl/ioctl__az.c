// ioctl__az @ ffffffff80ad8200  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

int ioctl__az(long param_1,long param_2,uint *param_3)

{
  undefined4 uVar1;
  undefined8 uVar2;
  code *pcVar3;
  int iVar4;
  uint uVar5;
  long lVar6;
  uint uVar7;
  int iVar8;
  uint *puVar9;
  uint uVar10;
  char *pcVar11;
  short sVar12;
  int iVar13;
  uint *puVar14;
  long *plVar15;
  uint uVar16;
  bool bVar17;
  int local_68 [12];
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar6 = devclass_get_softc(DAT_ffffffff83d864b0,0);
  iVar4 = 9;
  if (((param_1 == 0) || (param_3 == (uint *)0x0)) || (lVar6 == 0)) goto LAB_ffffffff80ad8a97;
  uVar10 = *param_3 & 3;
  if (uVar10 == 0) goto LAB_ffffffff80ad8a97;
  if (param_2 == 0x800c5a01 && param_3[1] == 6) {
    uVar5 = param_3[2];
    if ((((*param_3 & 1) != 0) && (iVar4 = 0x10, *(int *)(*(long *)(lVar6 + 0x160) + 8) == 1)) ||
       ((uVar10 != 1 && (iVar4 = 0x10, *(int *)(*(long *)(lVar6 + 0x160) + 0x110) == 1))))
    goto LAB_ffffffff80ad8a97;
    puVar9 = (uint *)(*(long *)(lVar6 + 0x20) + 0x38);
    if (*(long *)(lVar6 + 0x18) == 0) {
      uVar7 = in((short)puVar9);
      if (uVar5 != 0) goto LAB_ffffffff80ad82de;
LAB_ffffffff80ad8580:
      uVar7 = uVar7 | uVar10;
    }
    else {
      uVar7 = *puVar9;
      if (uVar5 == 0) goto LAB_ffffffff80ad8580;
LAB_ffffffff80ad82de:
      iVar4 = 0x16;
      if (uVar5 != 1) goto LAB_ffffffff80ad8a97;
      uVar7 = ~uVar10 & uVar7;
    }
    puVar9 = (uint *)(*(long *)(lVar6 + 0x20) + 0x38);
    if (*(long *)(lVar6 + 0x18) == 0) {
      out((short)puVar9,uVar7);
    }
    else {
      *puVar9 = uVar7;
    }
    goto LAB_ffffffff80ad8689;
  }
  if (param_2 == 0xc00c5a02 && param_3[1] == 8) {
    uVar10 = param_3[2];
    mtx_lock_flags(lVar6 + 0x90,0,0,0);
    uVar5 = *(uint *)(lVar6 + 0xa8);
    mtx_unlock_flags(lVar6 + 0x90,0,0,0);
    iVar4 = 0;
    if (uVar10 - uVar5 < 9 && (uVar5 < uVar10 && uVar10 != 0)) {
      uVar7 = 0;
      do {
        mtx_lock_flags(lVar6 + 0x90,0,0,0);
        iVar4 = _cv_timedwait_sig_sbt(lVar6 + 0x98,lVar6 + 0x78,DAT_ffffffff83b603d0 * 100,0,0x100);
        uVar5 = *(uint *)(lVar6 + 0xa8);
        mtx_unlock_flags(lVar6 + 0x90,0,0);
        if ((iVar4 < 0) || (7 < uVar7)) break;
        uVar7 = uVar7 + 1;
      } while (uVar5 < uVar10);
    }
    param_3[2] = uVar5;
    goto LAB_ffffffff80ad8a97;
  }
  plVar15 = (long *)((long)*(int *)(param_1 + 0x58) * 0x108 + *(long *)(lVar6 + 0x160));
  if (param_2 != 0xc00c5a02) {
    if (param_2 != 0x800c5a01) goto LAB_ffffffff80ad8a97;
    mtx_lock_flags(plVar15 + 0x1f,0,0,0);
    uVar10 = param_3[1];
    if (uVar10 < 8) {
      uVar5 = param_3[2];
      sVar12 = (short)uVar5;
      switch(uVar10) {
      case 0:
        uVar1 = *(undefined4 *)((long)&DAT_ffffffff815f2588 + (long)(short)plVar15[0xe] * 4 + 4);
        uVar10 = FUN_ffffffff80bf3570(uVar1);
        FUN_ffffffff80bf43d0(uVar1,(uint)(sVar12 != 1) | uVar10 & 0xfffffffe);
        uVar5 = (uint)(uVar5 != 0);
        uVar2 = **(undefined8 **)(*plVar15 + 8);
        iVar13 = *(int *)(*(undefined8 **)(*plVar15 + 8) + 1) * 0x10000000;
        iVar8 = (*(uint *)((long)&DAT_ffffffff815f1ce0 + (long)(short)plVar15[0xe] * 4 + 4) & 0xff)
                * 0x100000;
        iVar4 = iVar8 + iVar13;
        uVar10 = FUN_ffffffff80ad3e80(uVar2,iVar8 + 0xf7700 + iVar13);
        FUN_ffffffff80ad3e80(uVar2,(uVar10 & 0xfd) + uVar5 * 2 + 0x77700 + iVar4);
        uVar10 = FUN_ffffffff80ad3e80(uVar2,iVar8 + 0xf7800 + iVar13);
        FUN_ffffffff80ad3e80(uVar2,(uVar10 & 0xfd) + uVar5 * 2 + 0x77800 + iVar4);
        uVar10 = FUN_ffffffff80ad3e80(uVar2,iVar8 + 0xf7900 + iVar13);
        FUN_ffffffff80ad3e80(uVar2,(uVar10 & 0xfd) + uVar5 * 2 + 0x77900 + iVar4);
        uVar10 = FUN_ffffffff80ad3e80(uVar2,iVar8 + 0xf7a00 + iVar13);
        FUN_ffffffff80ad3e80(uVar2,(uVar10 & 0xfd) + uVar5 * 2 + 0x77a00 + iVar4);
        goto LAB_ffffffff80ad8a7a;
      case 1:
        iVar4 = 0x16;
        if (uVar5 < 3) {
          uVar2 = **(undefined8 **)(*plVar15 + 8);
          iVar4 = *(int *)(*(undefined8 **)(*plVar15 + 8) + 1);
          *(undefined4 *)(plVar15 + 3) = *(undefined4 *)(&DAT_ffffffff81a3eaa8 + (ulong)uVar5 * 4);
          uVar10 = *(uint *)((long)plVar15 + 0x8c);
          if (uVar10 != 0xffffffff) {
            puVar9 = (uint *)((long)plVar15 + 0x8c);
            uVar7 = iVar4 * 0x10000000;
            iVar4 = 1;
            uVar5 = uVar7 + 0xf0d00;
            puVar14 = puVar9;
            do {
              lVar6 = *plVar15;
              if ((((lVar6 != 0) && (*(long *)(lVar6 + 0x10) != 0)) &&
                  ((*(byte *)(lVar6 + 0x18) <= uVar10 &&
                   ((uVar10 < *(ushort *)(lVar6 + 0x1a) &&
                    (lVar6 = *(long *)(lVar6 + 0x10) +
                             (ulong)(uVar10 - *(byte *)(lVar6 + 0x18)) * 0x168, lVar6 != 0)))))) &&
                 ((*(byte *)(lVar6 + 0xd) & 2) != 0)) {
                uVar10 = FUN_ffffffff80ad3e80(uVar2,(uVar10 & 0xff) << 0x14 | uVar5);
                FUN_ffffffff80ad3e80
                          (uVar2,(*puVar14 & 0xff) << 0x14 |
                                 (uint)*(byte *)(plVar15 + 3) | uVar10 & 0x6f | uVar7 | 0x70d00);
                FUN_ffffffff80ad3e80(uVar2,(*puVar14 & 0xff) << 0x14 | uVar5);
              }
              uVar10 = puVar9[iVar4];
              puVar14 = puVar9 + iVar4;
              iVar4 = iVar4 + 1;
            } while (uVar10 != 0xffffffff);
          }
          iVar4 = 0;
          if ((long)(short)plVar15[0xf] < 2) {
            lVar6 = plVar15[3];
            uVar1 = *(undefined4 *)(&DAT_ffffffff815f22f8 + (long)(short)plVar15[0xf] * 4);
            uVar10 = FUN_ffffffff80bf3570(uVar1);
            if ((int)lVar6 == 0x80) {
              uVar5 = uVar10 & 0xfffffffb;
              uVar10 = uVar10 >> 8 & 0xff | 0x80;
            }
            else {
              if ((int)lVar6 == 0x10) {
                uVar5 = uVar10 | 4;
              }
              else {
                uVar5 = uVar10 & 0xfffffffb;
              }
              uVar10 = uVar10 >> 8 & 0x7f;
            }
            FUN_ffffffff80bf43d0(uVar1,uVar5 & 0xffff00ff | uVar10 << 8);
            FUN_ffffffff80bf3570(uVar1);
            goto LAB_ffffffff80ad8a7a;
          }
        }
        break;
      case 2:
        local_68[0] = 0;
        local_68[1] = 1;
        local_68[2] = 1;
        local_68[3] = 0;
        local_68[4] = 1;
        local_68[5] = 0;
        local_68[6] = 1;
        local_68[7] = 0;
        local_68[8] = 1;
        iVar4 = 0x10;
        if ((((int)plVar15[1] != 1) && (iVar4 = 0x16, 0xfffffff7 < uVar5 - 9)) &&
           (local_68[uVar5] != 0)) {
          uVar2 = **(undefined8 **)(*plVar15 + 8);
          iVar8 = (*(uint *)((long)&DAT_ffffffff815f1ce0 + (long)(short)plVar15[0xe] * 4 + 4) & 0xff
                  ) * 0x100000;
          iVar4 = *(int *)(*(undefined8 **)(*plVar15 + 8) + 1) * 0x10000000;
          uVar10 = iVar8 + iVar4;
          FUN_ffffffff80ad3e80(uVar2,iVar8 + 0x77701 + iVar4);
          bVar17 = uVar5 == 2;
          uVar5 = 0x77821;
          if (bVar17) {
            uVar5 = 0x77800;
          }
          uVar7 = 0x77941;
          if (bVar17) {
            uVar7 = 0x77900;
          }
          uVar16 = 0x77a61;
          if (bVar17) {
            uVar16 = 0x77a00;
          }
          FUN_ffffffff80ad3e80(uVar2,uVar5 | uVar10);
          FUN_ffffffff80ad3e80(uVar2,uVar7 | uVar10);
          FUN_ffffffff80ad3e80(uVar2,uVar16 | uVar10);
          *(short *)((long)plVar15 + 0xe) = sVar12;
          goto LAB_ffffffff80ad8a7a;
        }
        break;
      case 3:
        iVar4 = 0x10;
        if ((int)plVar15[1] != 1) {
          iVar4 = 0x16;
          if (sVar12 == 1) {
            iVar8 = 0x11;
          }
          else {
            if ((uVar5 & 0xffff) != 3) break;
            iVar8 = 0x13;
          }
          if ((*(uint *)(plVar15 + 0x10) >> iVar8 & 1) != 0) {
            *(byte *)((long)plVar15 + 0xd) = (byte)(uVar5 >> 0x10) & 1;
            *(short *)(plVar15 + 2) = sVar12;
            goto LAB_ffffffff80ad8a7a;
          }
        }
        break;
      case 4:
        iVar4 = 0x10;
        if ((int)plVar15[1] != 1) {
          iVar4 = 0x16;
          if ((int)uVar5 < 96000) {
            if (uVar5 == 0xac44) {
              iVar8 = 5;
            }
            else if (uVar5 == 48000) {
              iVar8 = 6;
            }
            else {
              if (uVar5 != 0x15888) break;
              iVar8 = 7;
            }
          }
          else if (uVar5 == 96000) {
            iVar8 = 8;
          }
          else if (uVar5 == 0x2b110) {
            iVar8 = 9;
          }
          else {
            if (uVar5 != 0x2ee00) break;
            iVar8 = 10;
          }
          if ((*(uint *)(plVar15 + 0x10) >> iVar8 & 1) != 0) {
            *(uint *)((long)plVar15 + 0x14) = uVar5;
            goto LAB_ffffffff80ad8a7a;
          }
        }
        break;
      case 5:
        iVar4 = 0x10;
        if (((int)plVar15[1] != 1) && (iVar4 = 0x16, 0xffff7fff < uVar5 - 0x8001)) {
          *(uint *)((long)plVar15 + 0x84) = uVar5;
          goto LAB_ffffffff80ad8a7a;
        }
        break;
      case 6:
switchD_ffffffff80ad845b_caseD_6:
        device_printf(*(undefined8 *)**(undefined8 **)(*plVar15 + 8),
                      "Error: Unexpected Set Command\n");
        iVar4 = 0x16;
        break;
      case 7:
        iVar4 = 0x10;
        if (((int)plVar15[1] != 1) && (iVar4 = 0x16, uVar5 < 2)) {
          *(char *)((long)plVar15 + 0xc) = (char)uVar5;
          goto LAB_ffffffff80ad8a7a;
        }
      }
    }
    else {
      if (uVar10 != 0x200) goto switchD_ffffffff80ad845b_caseD_6;
      FUN_ffffffff80ad8ac0(plVar15);
      bzero((void *)plVar15[0xd],0x10000);
      *(undefined1 *)(plVar15 + 0x20) = 1;
LAB_ffffffff80ad8a7a:
      iVar4 = 0;
    }
    mtx_unlock_flags(plVar15 + 0x1f,0,0,0);
    goto LAB_ffffffff80ad8a97;
  }
  mtx_lock_flags(plVar15 + 0x1f,0,0,0);
  switch(param_3[1]) {
  case 0:
  case 1:
    lVar6 = *plVar15;
    pcVar11 = "Not Support Yet.\n";
    goto LAB_ffffffff80ad8634;
  case 2:
    uVar10 = (uint)*(ushort *)((long)plVar15 + 0xe);
    break;
  case 3:
    param_3[2] = (uint)CONCAT12(*(undefined1 *)((long)plVar15 + 0xd),(short)plVar15[2]);
    goto LAB_ffffffff80ad867b;
  case 4:
    uVar10 = *(uint *)((long)plVar15 + 0x14);
    break;
  case 5:
    uVar10 = *(uint *)((long)plVar15 + 0x84);
    break;
  default:
    lVar6 = *plVar15;
    pcVar11 = "Error: Unexpected Set Command\n";
LAB_ffffffff80ad8634:
    device_printf(*(undefined8 *)**(undefined8 **)(lVar6 + 8),pcVar11);
    goto LAB_ffffffff80ad867b;
  case 7:
    uVar10 = (uint)*(byte *)((long)plVar15 + 0xc);
  }
  param_3[2] = uVar10;
LAB_ffffffff80ad867b:
  mtx_unlock_flags(plVar15 + 0x1f,0,0,0);
LAB_ffffffff80ad8689:
  iVar4 = 0;
LAB_ffffffff80ad8a97:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return iVar4;
}

