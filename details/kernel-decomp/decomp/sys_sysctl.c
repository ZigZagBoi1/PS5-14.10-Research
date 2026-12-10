// sys_sysctl @ ffffffff807611f0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong sys_sysctl(long param_1,undefined8 *param_2)

{
  undefined4 uVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  code *pcVar6;
  int iVar7;
  uint uVar8;
  ulong uVar9;
  ulong uVar10;
  long *in_GS_OFFSET;
  bool bVar11;
  bool bVar12;
  ulong uStack_100;
  long lStack_f8;
  int iStack_f0;
  long lStack_e8;
  ulong uStack_e0;
  ulong uStack_d8;
  undefined *puStack_d0;
  long lStack_c8;
  undefined8 uStack_c0;
  undefined8 uStack_b8;
  undefined *puStack_b0;
  ulong uStack_a8;
  undefined4 uStack_a0;
  int iStack_98;
  int iStack_94;
  long lStack_38;
  
  lStack_38 = ___stack_chk_guard;
  uVar8 = *(uint *)(param_2 + 1);
  uVar9 = 0x16;
  if (uVar8 - 0x19 < 0xffffffe9) goto LAB_ffffffff8076125f;
  uVar2 = *param_2;
  func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff815cf09b,0);
  uVar9 = copyin(uVar2,&iStack_98,(ulong)uVar8 << 2);
  if ((int)uVar9 != 0) goto LAB_ffffffff8076125f;
  if (iStack_98 == 5) {
    iVar7 = func_0xffffffff80811680(*(undefined8 *)(*(long *)(param_1 + 8) + 0x40));
    uVar9 = 0x16;
    if (iVar7 == 0) goto LAB_ffffffff8076125f;
  }
  if (((iStack_98 == 2) && (iStack_94 == 1)) && (iVar7 = func_0xffffffff80cf4720(0), iVar7 == 0)) {
    uVar9 = 2;
    goto LAB_ffffffff8076125f;
  }
  lVar3 = param_2[2];
  lVar4 = param_2[4];
  uVar2 = param_2[5];
  uVar1 = *(undefined4 *)(param_2 + 1);
  lVar5 = param_2[3];
  bzero(&lStack_f8,0x60);
  uStack_a0 = 0;
  lStack_f8 = param_1;
  if (lVar5 == 0) {
LAB_ffffffff80761349:
    uStack_a8 = uStack_e0;
    if (lVar3 != 0) {
      iVar7 = func_0xffffffff80743040(lVar3,uStack_e0,2);
      if (iVar7 != 0) {
        lStack_e8 = lVar3;
        goto LAB_ffffffff80761386;
      }
LAB_ffffffff807614f5:
      uVar9 = 0xe;
      goto LAB_ffffffff8076125f;
    }
LAB_ffffffff80761386:
    if (lVar4 != 0) {
      iVar7 = func_0xffffffff80743040(lVar4,uVar2,1);
      if (iVar7 == 0) goto LAB_ffffffff807614f5;
      lStack_c8 = lVar4;
      uStack_c0 = uVar2;
    }
    puStack_d0 = &UNK_ffffffff80471d48;
    puStack_b0 = &UNK_ffffffff80471c88;
    iStack_f0 = 1;
    iVar7 = func_0xffffffff80d2f990();
    if (((iVar7 != 0) && ((*(byte *)(*(long *)(*in_GS_OFFSET + 8) + 0x339) & 2) != 0)) &&
       ((*(byte *)(*in_GS_OFFSET + 0xec) & 4) == 0)) {
      func_0xffffffff8023ef10(&iStack_98,uVar1);
    }
    bVar12 = lStack_e8 != 0;
    bVar11 = 0x4000 < uStack_e0;
    if (bVar11 && bVar12) {
      func_0xffffffff80e78f30(0xffffffff837ca618,0,0,0);
    }
    uStack_d8 = 0;
    uStack_b8 = 0;
    uVar10 = func_0xffffffff80760da0(&iStack_98,uVar1,&lStack_f8);
    if ((int)uVar10 == 0x23) {
      do {
        func_0xffffffff80e32cb0(0xfffffffe);
        uStack_d8 = 0;
        uStack_b8 = 0;
        uVar10 = func_0xffffffff80760da0(&iStack_98,uVar1,&lStack_f8);
      } while ((int)uVar10 == 0x23);
    }
    if (uStack_a8 == 0 || iStack_f0 != 2) {
      if (!(!bVar11 || !bVar12)) goto LAB_ffffffff80761520;
LAB_ffffffff807614ee:
      iVar7 = (int)uVar10;
      uVar9 = uVar10;
    }
    else {
      uVar10 = uVar10 & 0xffffffff;
      func_0xffffffff80743130(lStack_e8);
      if (!(bVar11 && bVar12)) goto LAB_ffffffff807614ee;
LAB_ffffffff80761520:
      uVar9 = uVar10 & 0xffffffff;
      func_0xffffffff80e798b0(0xffffffff837ca618,0,0);
      iVar7 = (int)uVar10;
    }
    if ((iVar7 == 0xc) || ((int)uVar9 == 0)) {
      uStack_100 = uStack_a8;
      if (uStack_d8 < uStack_a8) {
        uStack_100 = uStack_d8;
      }
      if (lStack_e8 == 0) {
        uStack_100 = uStack_d8;
      }
    }
  }
  else {
    func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff815cf09b,0);
    uVar9 = copyin(lVar5,&uStack_e0,8);
    if ((int)uVar9 == 0) goto LAB_ffffffff80761349;
  }
  if (((int)uVar9 == 0xc) || ((int)uVar9 == 0)) {
    lVar3 = param_2[3];
    if (lVar3 != 0) {
      func_0xffffffff80e46cc0(*in_GS_OFFSET,&UNK_ffffffff8158597b,0);
      uVar8 = func_0xffffffff80460e00(&uStack_100,lVar3,8);
      uVar9 = uVar9 & 0xffffffff;
      if (uVar8 != 0) {
        uVar9 = (ulong)uVar8;
      }
    }
  }
LAB_ffffffff8076125f:
  if (___stack_chk_guard != lStack_38) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return uVar9;
}

