// sx_xunlock @ ffffffff80e798b0  (PS5 kernel 14.22, Ghidra decompilation)


void sx_xunlock(long param_1)

{
  short *psVar1;
  ulong uVar2;
  code *pcVar3;
  undefined *puVar4;
  int iVar5;
  long lVar6;
  undefined8 uVar7;
  ulong *in_GS_OFFSET;
  bool bVar8;
  
  puVar4 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
  uVar2 = *in_GS_OFFSET;
  if (*(short *)(uVar2 + 0x114) != 0) {
    return;
  }
  if (*(int *)(param_1 + 0xc) == 0 && DAT_ffffffff81d0b7e8 != 0) {
    if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                    -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
            -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82e40be0,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
    }
    (*(code *)puVar4)(DAT_ffffffff81d0b7e8,param_1,0,0,0,0);
  }
  if (*(ulong *)(param_1 + 0x18) == uVar2) {
    LOCK();
    bVar8 = uVar2 == *(ulong *)(param_1 + 0x18);
    if (bVar8) {
      *(ulong *)(param_1 + 0x18) = 1;
    }
    UNLOCK();
    if (bVar8) goto LAB_ffffffff80e799b7;
  }
  if (*(short *)(*in_GS_OFFSET + 0x114) == 0) {
    if (((*(ulong *)(param_1 + 0x18) & 0xfffffffffffffff1) == *in_GS_OFFSET) &&
       (*(int *)(param_1 + 0xc) != 0)) {
      iVar5 = *(int *)(param_1 + 0xc) + -1;
      *(int *)(param_1 + 0xc) = iVar5;
      if (iVar5 == 0) {
        LOCK();
        *(ulong *)(param_1 + 0x18) = *(ulong *)(param_1 + 0x18) & 0xfffffffffffffff7;
        UNLOCK();
      }
    }
    else {
      FUN_ffffffff80e46a70(param_1);
      lVar6 = 1;
      uVar7 = 0;
      if (((*(ulong *)(param_1 + 0x18) & 2) != 0) &&
         (iVar5 = FUN_ffffffff80e46f20(param_1,1), iVar5 != 0)) {
        uVar7 = 1;
        lVar6 = (ulong)((uint)*(undefined8 *)(param_1 + 0x18) & 4) + 1;
      }
      *(long *)(param_1 + 0x18) = lVar6;
      iVar5 = FUN_ffffffff80e47ad0(param_1,3,0,uVar7);
      FUN_ffffffff80e46af0(param_1);
      if (iVar5 != 0) {
        FUN_ffffffff80743bf0();
      }
    }
  }
LAB_ffffffff80e799b7:
  psVar1 = (short *)(uVar2 + 0x112);
  *psVar1 = *psVar1 + -1;
  if (*psVar1 < 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710(0xffffffff80e799c9,"_sx_xunlock",(long)*(short *)(uVar2 + 0x112));
    FUN_ffffffff80ec8050(0xb,"%s: td_slp_locks %d\n","_sx_xunlock",(int)*(short *)(uVar2 + 0x112));
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return;
}

