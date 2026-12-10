// ioctl__mas @ ffffffff809f7110  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Type propagation algorithm not settling */
/* name basis: cdevsw */

undefined8 ioctl__mas(long param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  int *piVar1;
  undefined8 *puVar2;
  byte bVar3;
  byte bVar4;
  long lVar5;
  code *pcVar6;
  int iVar7;
  undefined8 uVar8;
  byte bVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  long lVar15;
  undefined8 *in_GS_OFFSET;
  undefined8 local_58;
  int local_50;
  int local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar5 = *(long *)(param_1 + 0xa8);
  mtx_lock_flags(&DAT_ffffffff83c751c0,0,0,0);
  do {
    if (DAT_ffffffff83c751c8 == 0) {
      DAT_ffffffff83c751c8 = 1;
      mtx_unlock_flags(&DAT_ffffffff83c751c0,0,0,0);
      if (DAT_ffffffff83c751a0 == 0) {
        mtx_lock_flags(&DAT_ffffffff83c751c0,0,0,0);
        DAT_ffffffff83c751c8 = 0;
        wakeup(&DAT_ffffffff83c751c8);
        mtx_unlock_flags(&DAT_ffffffff83c751c0,0,0,0);
        uVar8 = 6;
        goto LAB_ffffffff809f7709;
      }
      uVar14 = 0xffffffe7;
      if (param_2 < 0x80086d03) {
        if (param_2 < 0x80086d01) {
          if (param_2 == 0x20046d00) {
            uVar14 = (uint)*(byte *)(lVar5 + 0xcc);
          }
          else if (param_2 == 0x20046dff) {
            *(byte *)(lVar5 + 0x19) = *(byte *)(lVar5 + 0x19) | 1;
            uVar14 = 0;
          }
          goto switchD_ffffffff809f7459_caseD_6;
        }
        if (param_2 == 0x80086d01) {
          if (*(char *)(lVar5 + 0xcc) == '\x04') {
            FUN_ffffffff809f7750
                      (lVar5,0,(byte)*param_3,*(byte *)((long)param_3 + 1),
                       *(byte *)((long)param_3 + 2));
            uVar14 = 0;
            goto switchD_ffffffff809f7459_caseD_6;
          }
          uVar14 = 0xfffffff0;
          if (*(char *)(lVar5 + 0xcc) != '\0') goto switchD_ffffffff809f7459_caseD_6;
          bVar4 = (byte)*param_3;
          bVar9 = *(byte *)((long)param_3 + 1);
          bVar3 = *(byte *)((long)param_3 + 2);
        }
        else {
          if (param_2 != 0x80086d02) goto switchD_ffffffff809f7459_caseD_6;
          bVar4 = (byte)*param_3;
          bVar3 = *(byte *)((long)param_3 + 1);
          bVar9 = 5;
        }
        FUN_ffffffff809f7750(lVar5,1,bVar4,bVar9,bVar3);
        uVar14 = 0;
        goto switchD_ffffffff809f7459_caseD_6;
      }
      if (param_2 < 0x80106dfc) {
        if (param_2 != 0x80086d03) {
          if (param_2 == 0x80086dfe) {
            uVar14 = *param_3;
            if ((uVar14 & 1) != 0) {
              *(byte *)(lVar5 + 0x19) = *(byte *)(lVar5 + 0x19) ^ 1;
            }
            if ((uVar14 & 2) != 0) {
              *(byte *)(lVar5 + 0x19) = *(byte *)(lVar5 + 0x19) ^ 2;
            }
            if ((uVar14 & 4) != 0) {
              *(byte *)(lVar5 + 0x19) = *(byte *)(lVar5 + 0x19) ^ 4;
            }
            if ((uVar14 & 8) != 0) {
              *(byte *)(lVar5 + 0x19) = *(byte *)(lVar5 + 0x19) ^ 8;
            }
            uVar10 = *(uint *)(lVar5 + 0x18);
            if ((uVar14 & 0x10) != 0) {
              uVar10 = uVar10 ^ 0x1000;
              *(uint *)(lVar5 + 0x18) = uVar10;
            }
            if ((uVar14 & 0x20) != 0) {
              uVar10 = uVar10 ^ 0x2000;
              *(uint *)(lVar5 + 0x18) = uVar10;
            }
            uVar14 = uVar10 >> 8 & 0x3f;
          }
          goto switchD_ffffffff809f7459_caseD_6;
        }
        bVar9 = (byte)*param_3;
        bVar4 = *(byte *)((long)param_3 + 1);
        uVar14 = 0;
        *(byte *)(lVar5 + 0xce) = bVar9;
        *(undefined8 *)(lVar5 + 0xd0) = 0x28b0a;
        *(byte *)(lVar5 + 0xcf) = bVar4;
        if (8 < *(byte *)(lVar5 + 0xcc) - 1) goto switchD_ffffffff809f7459_caseD_6;
        switch((uint)*(byte *)(lVar5 + 0xcc)) {
        case 1:
          *(undefined1 *)(lVar5 + 0xcc) = 7;
          iVar7 = ((ushort)bVar4 + 1) * (uint)*(byte *)(lVar5 + 0xcd);
          goto LAB_ffffffff809f76b0;
        case 2:
          *(undefined1 *)(lVar5 + 0xcc) = 8;
          goto switchD_ffffffff809f7459_caseD_6;
        case 3:
          *(undefined1 *)(lVar5 + 0xcc) = 5;
          uVar10 = (uint)bVar9;
          uVar13 = *(byte *)(lVar5 + 0xcd) ^ 0xff;
          break;
        default:
          if (bVar9 == 0) {
            *(undefined2 *)(lVar5 + 0xcc) = 6;
            *(undefined8 *)(lVar5 + 0xd8) = 0;
          }
          else {
            *(undefined1 *)(lVar5 + 0xcc) = 5;
          }
        case 6:
        case 8:
          goto switchD_ffffffff809f7459_caseD_6;
        case 7:
          uVar10 = (uint)(ushort)bVar4;
          uVar13 = (uint)*(byte *)(lVar5 + 0xcd);
          break;
        case 9:
          *(undefined1 *)(lVar5 + 0xcc) = 6;
          goto switchD_ffffffff809f7459_caseD_6;
        }
        iVar7 = (uVar10 + 1) * uVar13;
LAB_ffffffff809f76b0:
        *(uint *)(lVar5 + 0xd4) = (iVar7 + 0x7fU & 0xffff) / 0xff;
        goto switchD_ffffffff809f7459_caseD_6;
      }
      if (param_2 == 0x80106dfc) {
        if (0 < *(int *)(lVar5 + 0x10e8)) {
          uVar10 = param_3[2];
          uVar14 = 0xffffffea;
          if (uVar10 < 0x20) goto switchD_ffffffff809f7459_caseD_6;
          local_4c = *(int *)(lVar5 + 0x10ec);
          lVar15 = *(long *)param_3;
          puVar2 = (undefined8 *)(lVar5 + 0xe8 + (long)local_4c * 0x10);
          local_58 = *puVar2;
          local_48 = *(undefined4 *)(lVar5 + 0x10f0);
          local_44 = *(undefined4 *)(lVar5 + 0x10f4);
          local_40 = *(undefined4 *)(lVar5 + 0x10f8);
          local_3c = 0;
          local_50 = *(int *)(lVar5 + 0x10e8);
          iVar7 = FUN_ffffffff809f7890(&local_58,lVar15,0x20);
          uVar14 = 0xfffffff2;
          if (iVar7 != 0) goto switchD_ffffffff809f7459_caseD_6;
          uVar10 = uVar10 - 0x20;
          if ((int)*(uint *)((long)puVar2 + 0xc) < (int)uVar10) {
            uVar10 = *(uint *)((long)puVar2 + 0xc);
          }
          uVar12 = *(int *)(lVar5 + 0x38) - *(int *)(puVar2 + 1);
          uVar13 = uVar10;
          if ((int)uVar12 < (int)uVar10) {
            uVar13 = uVar12;
          }
          iVar7 = -(uVar12 - uVar10);
          if ((int)uVar10 <= (int)uVar12) {
            iVar7 = 0;
          }
          if (0 < (int)uVar13) {
            lVar15 = lVar15 + 0x20;
            iVar11 = FUN_ffffffff809f7890
                               ((long)*(int *)(puVar2 + 1) + *(long *)(lVar5 + 0x30),lVar15,
                                (ulong)uVar13);
            if ((iVar11 != 0) ||
               ((0 < iVar7 &&
                (iVar7 = FUN_ffffffff809f7890
                                   (*(undefined8 *)(lVar5 + 0x30),lVar15 + (ulong)uVar13,iVar7),
                iVar7 != 0)))) goto switchD_ffffffff809f7459_caseD_6;
          }
          uVar14 = uVar10 + 0x20;
          *(int *)(lVar5 + 0x10f8) = *(int *)(lVar5 + 0x10f8) - *(int *)((long)puVar2 + 0xc);
          *(int *)(lVar5 + 0x10e8) = *(int *)(lVar5 + 0x10e8) + -1;
          iVar7 = *(int *)(lVar5 + 0x10ec) + 1;
          if (0xff < iVar7) {
            iVar7 = 0;
          }
          *(int *)(lVar5 + 0x10ec) = iVar7;
          goto switchD_ffffffff809f7459_caseD_6;
        }
      }
      else {
        if (param_2 != 0x80106dfd) goto switchD_ffffffff809f7459_caseD_6;
        uVar10 = param_3[2];
        if (0 < (int)uVar10) {
          lVar15 = *(long *)param_3;
          iVar7 = *(int *)(lVar5 + 0x10e8);
          uVar14 = 0;
          goto LAB_ffffffff809f7360;
        }
      }
      uVar14 = 0;
      goto switchD_ffffffff809f7459_caseD_6;
    }
    iVar7 = ipmi_sleep_e322f0(&DAT_ffffffff83c751c8,&DAT_ffffffff83c751a8,0x1000,"SceMasLock",0,0,
                              0x100);
  } while (iVar7 == 0);
  mtx_unlock_flags(&DAT_ffffffff83c751c0,0,0,0);
  uVar8 = 4;
  goto LAB_ffffffff809f7709;
  while( true ) {
    piVar1 = (int *)(lVar5 + 0xf4 + (long)*(int *)(lVar5 + 0x10ec) * 0x10);
    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar7 = copyout(piVar1,lVar15,4);
    if (iVar7 != 0) {
      uVar14 = 0xfffffff2;
      goto switchD_ffffffff809f7459_caseD_6;
    }
    uVar14 = uVar14 + 1;
    lVar15 = lVar15 + 4;
    *(int *)(lVar5 + 0x10f8) = *(int *)(lVar5 + 0x10f8) - *piVar1;
    iVar11 = *(int *)(lVar5 + 0x10ec) + 1;
    iVar7 = *(int *)(lVar5 + 0x10e8) + -1;
    *(int *)(lVar5 + 0x10e8) = iVar7;
    if (0xff < iVar11) {
      iVar11 = 0;
    }
    *(int *)(lVar5 + 0x10ec) = iVar11;
    if (uVar10 == uVar14) break;
LAB_ffffffff809f7360:
    if (iVar7 < 1) goto switchD_ffffffff809f7459_caseD_6;
  }
  uVar14 = uVar10;
switchD_ffffffff809f7459_caseD_6:
  mtx_lock_flags(&DAT_ffffffff83c751c0,0,0,0);
  DAT_ffffffff83c751c8 = 0;
  wakeup(&DAT_ffffffff83c751c8);
  mtx_unlock_flags(&DAT_ffffffff83c751c0,0,0,0);
  uVar8 = 0;
  *(long *)(param_5 + 0x408) = (long)(int)uVar14;
LAB_ffffffff809f7709:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return uVar8;
}

