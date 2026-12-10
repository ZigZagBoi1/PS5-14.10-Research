// p_cansee @ ffffffff804b2940  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 p_cansee(long param_1,long param_2)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  uint *puVar4;
  int iVar5;
  undefined8 uVar6;
  long lVar7;
  int iVar8;
  int iVar9;
  
  uVar6 = func_0xffffffff80e16500();
  if ((int)uVar6 == 0) {
    if (((_DAT_ffffffff81cd3d70 == 0) && (*(int *)(param_1 + 8) != *(int *)(param_2 + 8))) &&
       (iVar5 = func_0xffffffff80d07800(param_1,0x3c,0), iVar5 != 0)) {
      return 3;
    }
    if (_DAT_ffffffff81cd3d74 == 0) {
      if (0 < (long)*(int *)(param_1 + 0x10)) {
        puVar4 = *(uint **)(param_2 + 0x118);
        lVar7 = 0;
        do {
          uVar2 = *(uint *)(*(long *)(param_1 + 0x118) + lVar7 * 4);
          if (*puVar4 == uVar2) goto LAB_ffffffff804b2992;
          iVar3 = *(int *)(param_2 + 0x10);
          iVar5 = 1;
          if (1 < iVar3) {
            iVar5 = 1;
            iVar8 = iVar3;
            do {
              while( true ) {
                iVar9 = (iVar8 - iVar5) / 2;
                iVar1 = iVar9 + iVar5;
                if (uVar2 <= puVar4[iVar1]) break;
                iVar5 = iVar9 + 1 + iVar5;
                if (iVar8 <= iVar5) goto LAB_ffffffff804b2a32;
              }
              iVar8 = iVar1;
            } while (iVar5 < iVar1);
          }
LAB_ffffffff804b2a32:
          if ((iVar5 < iVar3) && (puVar4[iVar5] == uVar2)) goto LAB_ffffffff804b2992;
          lVar7 = lVar7 + 1;
        } while (lVar7 != *(int *)(param_1 + 0x10));
      }
      iVar5 = func_0xffffffff80d07800(param_1,0x3b,0);
      if (iVar5 != 0) {
        return 3;
      }
    }
LAB_ffffffff804b2992:
    uVar6 = 0;
  }
  return uVar6;
}

