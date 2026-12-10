// sx_sunlock @ ffffffff80e79700  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Type propagation algorithm not settling */

void sx_sunlock(long param_1)

{
  short *psVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  code *pcVar5;
  undefined *puVar6;
  int iVar7;
  long *in_GS_OFFSET;
  bool bVar8;
  
  puVar6 = PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8;
  lVar2 = *in_GS_OFFSET;
  if (*(short *)(lVar2 + 0x114) != 0) {
    return;
  }
  lVar3 = *(long *)(param_1 + 0x18);
  if (DAT_ffffffff81d0b7e8 != 0) {
    if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                    -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8) >> 3 |
            -(long)PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82e40bc0,PTR_thunk_FUN_ffffffff8053f1a0_ffffffff81cdc3e8);
    }
    (*(code *)puVar6)(DAT_ffffffff81d0b7e8,param_1,1,0,0,0);
  }
  if (lVar3 != 0x15) {
    LOCK();
    bVar8 = lVar3 == *(long *)(param_1 + 0x18);
    if (bVar8) {
      *(long *)(param_1 + 0x18) = lVar3 + -0x10;
    }
    UNLOCK();
    if (bVar8) goto LAB_ffffffff80e797f5;
  }
  if (*(short *)(*in_GS_OFFSET + 0x114) == 0) {
    do {
      while (uVar4 = *(ulong *)(param_1 + 0x18), uVar4 < 0x20) {
        if ((uVar4 & 4) == 0) {
          LOCK();
          bVar8 = *(long *)(param_1 + 0x18) == 0x11;
          if (bVar8) {
            *(long *)(param_1 + 0x18) = 1;
          }
          UNLOCK();
          if (bVar8) goto LAB_ffffffff80e797f5;
        }
        else {
          FUN_ffffffff80e46a70(param_1);
          LOCK();
          bVar8 = *(long *)(param_1 + 0x18) == 0x15;
          if (bVar8) {
            *(long *)(param_1 + 0x18) = 1;
          }
          UNLOCK();
          if (bVar8) {
            iVar7 = FUN_ffffffff80e47ad0(param_1,3,0,0);
            FUN_ffffffff80e46af0(param_1);
            if (iVar7 != 0) {
              FUN_ffffffff80743bf0();
            }
            goto LAB_ffffffff80e797f5;
          }
          FUN_ffffffff80e46af0(param_1);
        }
      }
      LOCK();
      bVar8 = uVar4 == *(ulong *)(param_1 + 0x18);
      if (bVar8) {
        *(ulong *)(param_1 + 0x18) = uVar4 - 0x10;
      }
      UNLOCK();
    } while (!bVar8);
  }
LAB_ffffffff80e797f5:
  psVar1 = (short *)(lVar2 + 0x112);
  *psVar1 = *psVar1 + -1;
  if (*psVar1 < 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a01710(0xffffffff80e79854,"_sx_sunlock",(long)*(short *)(lVar2 + 0x112));
    FUN_ffffffff80ec8050(7,"%s: td_slp_locks %d\n","_sx_sunlock",(int)*(short *)(lVar2 + 0x112));
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  return;
}

