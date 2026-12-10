// pcan_4b2a70 @ ffffffff804b2a70  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (strong) */

undefined8 pcan_4b2a70(long param_1,long param_2,uint param_3)

{
  uint uVar1;
  long lVar2;
  uint *puVar3;
  int iVar4;
  undefined8 uVar5;
  long lVar6;
  int iVar7;
  long lVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  
  lVar2 = *(long *)(param_1 + 8);
  uVar5 = 0;
  if (lVar2 != param_2) {
    if (param_3 == 0x13) {
      if (*(long *)(*(long *)(lVar2 + 0xb38) + 0x18) == *(long *)(*(long *)(param_2 + 0xb38) + 0x18)
         ) {
        return 0;
      }
    }
    else if (((param_3 & 0xfffffffc) == 0x20 && *(long *)(lVar2 + 3000) != 0) &&
            (*(long *)(lVar2 + 3000) == *(long *)(param_2 + 3000))) {
      return 0;
    }
    lVar2 = *(long *)(param_1 + 0x140);
    uVar5 = maybe_prison_check(lVar2,*(undefined8 *)(param_2 + 0x40));
    if ((int)uVar5 == 0) {
      lVar6 = *(long *)(param_2 + 0x40);
      if ((DAT_ffffffff81cd3d70 == 0) && (*(int *)(lVar2 + 8) != *(int *)(lVar6 + 8))) {
        iVar4 = maybe_priv_check_cred(lVar2,0x3c,0);
        if (iVar4 != 0) {
          return 3;
        }
        lVar6 = *(long *)(param_2 + 0x40);
      }
      if (DAT_ffffffff81cd3d74 == 0) {
        if (0 < (long)*(int *)(lVar2 + 0x10)) {
          puVar3 = *(uint **)(lVar6 + 0x118);
          lVar8 = 0;
          do {
            uVar1 = *(uint *)(*(long *)(lVar2 + 0x118) + lVar8 * 4);
            if (*puVar3 == uVar1) goto LAB_ffffffff804b2b3f;
            iVar4 = *(int *)(lVar6 + 0x10);
            iVar9 = 1;
            if (1 < iVar4) {
              iVar9 = 1;
              iVar10 = iVar4;
              do {
                while( true ) {
                  iVar7 = (iVar10 - iVar9) / 2;
                  iVar11 = iVar7 + iVar9;
                  if (uVar1 <= puVar3[iVar11]) break;
                  iVar9 = iVar7 + 1 + iVar9;
                  if (iVar10 <= iVar9) goto LAB_ffffffff804b2c30;
                }
                iVar10 = iVar11;
              } while (iVar9 < iVar11);
            }
LAB_ffffffff804b2c30:
            if ((iVar9 < iVar4) && (puVar3[iVar9] == uVar1)) goto LAB_ffffffff804b2b3f;
            lVar8 = lVar8 + 1;
          } while (lVar8 != *(int *)(lVar2 + 0x10));
        }
        iVar4 = maybe_priv_check_cred(lVar2,0x3b,0);
        if (iVar4 != 0) {
          return 3;
        }
      }
LAB_ffffffff804b2b3f:
      if ((((DAT_ffffffff81cd3cd8 == 0) || ((*(byte *)(param_2 + 0xb1) & 1) == 0)) ||
          ((param_3 < 0x20 && ((0xc066c207U >> (param_3 & 0x1f) & 1) != 0)))) ||
         (uVar5 = maybe_priv_check_cred(lVar2,0xe7,0), (int)uVar5 == 0)) {
        iVar4 = *(int *)(*(long *)(param_2 + 0x40) + 8);
        if ((((*(int *)(lVar2 + 8) == iVar4) ||
             (iVar9 = *(int *)(*(long *)(param_2 + 0x40) + 0xc), *(int *)(lVar2 + 8) == iVar9)) ||
            (*(int *)(lVar2 + 4) == iVar4)) ||
           ((*(int *)(lVar2 + 4) == iVar9 ||
            (uVar5 = maybe_priv_check_cred(lVar2,0xe6,0), (int)uVar5 == 0)))) {
          uVar5 = 0;
        }
      }
    }
  }
  return uVar5;
}

