// hv_get_tmr_violation_error @ ffffffff80e42c40  (PS5 kernel 14.22, Ghidra decompilation)


int hv_get_tmr_violation_error(long param_1)

{
  long *plVar1;
  int iVar2;
  int iVar3;
  undefined8 extraout_RDX;
  undefined8 uVar4;
  long lVar5;
  ulong uVar6;
  undefined8 *puVar7;
  undefined8 *in_GS_OFFSET;
  
  plVar1 = (long *)*in_GS_OFFSET;
  uVar6 = 0;
  func_0xffffffff806d0770(plVar1,0,&UNK_ffffffff8159a653,0x1e0);
  func_0xffffffff808c3b10(plVar1);
  uVar4 = 0;
  lVar5 = *plVar1 + 0x18;
  func_0xffffffff806d03f0(lVar5,0,0,0);
  puVar7 = (undefined8 *)(param_1 + 0x18);
  iVar3 = 0;
  do {
    vmmcall();
    puVar7[-3] = uVar6 & 0xffffffff;
    puVar7[-2] = extraout_RDX;
    puVar7[-1] = lVar5;
    *puVar7 = uVar4;
    iVar2 = 0xd;
    if (iVar3 != 0) {
      iVar2 = iVar3;
    }
    iVar3 = iVar2;
    uVar6 = uVar6 + 1;
    puVar7 = puVar7 + 4;
  } while (uVar6 != 0x10);
  func_0xffffffff806d0770(plVar1,0,&UNK_ffffffff8159a653,0x1f6);
  func_0xffffffff808c3bb0(plVar1);
  func_0xffffffff806d03f0(*plVar1 + 0x18,0,0,0);
  return iVar3;
}

