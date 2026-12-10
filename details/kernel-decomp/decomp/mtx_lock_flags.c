// mtx_lock_flags @ ffffffff806cf8d0  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void mtx_lock_flags(ulong *param_1)

{
  ulong *puVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  code *UNRECOVERED_JUMPTABLE;
  short sVar5;
  long lVar6;
  undefined8 uVar7;
  long lVar8;
  long lVar9;
  uint uVar10;
  ulong uVar11;
  uint uVar12;
  ulong *puVar13;
  ulong *in_GS_OFFSET;
  long lStack_60;
  uint uStack_4c;
  undefined8 uStack_48;
  undefined8 uStack_40;
  long lStack_38;
  undefined8 uStack_30;
  
  uVar4 = *in_GS_OFFSET;
  if (*(short *)(uVar4 + 0x114) != 0) {
    return;
  }
  if (*(int *)(uVar4 + 0x138) != 0) {
    uStack_30 = 0xffffffff806cf941;
    func_0xffffffff80a01050();
    uStack_30 = 0xffffffff806cf94d;
    func_0xffffffff80a00f10(0xffffffff806cf93c);
    uStack_30 = 0xffffffff806cf960;
    func_0xffffffff80ec8050(0xb,&UNK_ffffffff8153324e);
                    /* WARNING: Does not return */
    UNRECOVERED_JUMPTABLE = (code *)invalidInstructionException();
    (*UNRECOVERED_JUMPTABLE)();
  }
  *(short *)(uVar4 + 0x10a) = *(short *)(uVar4 + 0x10a) + 1;
  if (*param_1 == 4) {
    LOCK();
    uVar2 = *param_1;
    if (uVar2 == 4) {
      *param_1 = uVar4;
    }
    UNRECOVERED_JUMPTABLE = pcRamffffffff81cdc3e8;
    UNLOCK();
    if (uVar2 == 4) {
      if (lRamffffffff81d0b2a8 == 0) {
        return;
      }
      if (1 < ((ulong)((long)&UNK_ffffffff80470288 + -(long)pcRamffffffff81cdc3e8) >> 3 |
              -(long)pcRamffffffff81cdc3e8 << 0x3d)) {
        uStack_30 = 0xffffffff806cf9b6;
        func_0xffffffff80658740(0xffffffff81d0a4f0,pcRamffffffff81cdc3e8);
      }
                    /* WARNING: Could not recover jumptable at 0xffffffff806cf9a1. Too many branches
                        */
                    /* WARNING: Treating indirect jump as call */
      (*UNRECOVERED_JUMPTABLE)(lRamffffffff81d0b2a8,param_1 + -3,0,0,0,0);
      return;
    }
  }
  lStack_38 = ___stack_chk_guard;
  uVar2 = *in_GS_OFFSET;
  if (*(short *)(uVar2 + 0x114) == 0) {
    uStack_48 = 0xffffffff81d0a5b0;
    uStack_40 = 0;
    if ((*param_1 & 0xfffffffffffffff8) != uVar2) {
      sVar5 = *(short *)(uVar2 + 0x10a) + -1;
      *(short *)(uVar2 + 0x10a) = sVar5;
      if (-1 < sVar5) {
        puVar1 = param_1 + -3;
        if (((*(byte *)(uVar2 + 0x108) & 4) != 0) &&
           ((int)*(short *)(uVar2 + 0x10e) + (int)*(short *)(uVar2 + 0x10c) + (int)sVar5 == 0)) {
          func_0xffffffff808c3030(uVar2);
        }
        lVar6 = func_0xffffffff806e71b0(puVar1);
        uVar10 = 0;
        lStack_60 = 0;
        uStack_4c = 0;
LAB_ffffffff806cfaa8:
        puVar13 = param_1 + -3;
        if (*param_1 == 4) {
          *(short *)(uVar2 + 0x10a) = *(short *)(uVar2 + 0x10a) + 1;
          LOCK();
          uVar11 = *param_1;
          if (uVar11 == 4) {
            *param_1 = uVar4;
          }
          UNLOCK();
          if (uVar11 == 4) {
            lVar8 = func_0xffffffff806e71b0(puVar13);
            UNRECOVERED_JUMPTABLE = pcRamffffffff81cdc3e8;
            if (lRamffffffff81d0b2a8 != 0) {
              if (1 < ((ulong)((long)&UNK_ffffffff80470288 + -(long)pcRamffffffff81cdc3e8) >> 3 |
                      -(long)pcRamffffffff81cdc3e8 << 0x3d)) {
                func_0xffffffff80658740(0xffffffff81d0a5c0,pcRamffffffff81cdc3e8);
              }
              (*UNRECOVERED_JUMPTABLE)(lRamffffffff81d0b2a8,puVar1,0,0,0,0);
            }
            UNRECOVERED_JUMPTABLE = pcRamffffffff81cdc3e8;
            if (lStack_60 != 0 && lRamffffffff81d0b3c8 != 0) {
              if (1 < ((ulong)((long)&UNK_ffffffff80470288 + -(long)pcRamffffffff81cdc3e8) >> 3 |
                      -(long)pcRamffffffff81cdc3e8 << 0x3d)) {
                func_0xffffffff80658740(0xffffffff81d0a5e0,pcRamffffffff81cdc3e8);
              }
              (*UNRECOVERED_JUMPTABLE)(lRamffffffff81d0b3c8,puVar1,lStack_60,0,0,0);
            }
            UNRECOVERED_JUMPTABLE = pcRamffffffff81cdc3e8;
            if (uStack_4c < uStack_40._4_4_ && lRamffffffff81d0b368 != 0) {
              if (1 < ((ulong)((long)&UNK_ffffffff80470288 + -(long)pcRamffffffff81cdc3e8) >> 3 |
                      -(long)pcRamffffffff81cdc3e8 << 0x3d)) {
                func_0xffffffff80658740(0xffffffff81d0a600,pcRamffffffff81cdc3e8);
              }
              (*UNRECOVERED_JUMPTABLE)
                        (lRamffffffff81d0b368,puVar1,lVar8 - (lStack_60 + lVar6),0,0,0);
            }
            goto LAB_ffffffff806cfcbe;
          }
          sVar5 = *(short *)(uVar2 + 0x10a) + -1;
          *(short *)(uVar2 + 0x10a) = sVar5;
          if (sVar5 < 0) goto LAB_ffffffff806cfcda;
          if (((*(byte *)(uVar2 + 0x108) & 4) != 0) &&
             ((int)*(short *)(uVar2 + 0x10e) + (int)*(short *)(uVar2 + 0x10c) + (int)sVar5 == 0)) {
            func_0xffffffff808c3030(uVar2);
          }
        }
        uStack_40 = CONCAT44(uStack_40._4_4_ + 1,(undefined4)uStack_40);
        if (uVar10 < 10 && *param_1 != 4) {
          uVar11 = *param_1 & 0xfffffffffffffff8;
          uVar10 = uVar10 + 1;
          if (*(int *)(uVar11 + 0x400) != 4) goto LAB_ffffffff806cfbb0;
          if ((*param_1 & 0xfffffffffffffff8) == uVar11) {
            uVar12 = 0;
            do {
              if ((*(int *)(uVar11 + 0x400) != 4) || (3999 < uVar12)) break;
              func_0xffffffff80c41730(&uStack_48);
              uVar12 = uVar12 + 1;
            } while ((*param_1 & 0xfffffffffffffff8) == uVar11);
          }
        }
        else {
LAB_ffffffff806cfbb0:
          uVar7 = func_0xffffffff806363e0(puVar13);
          uVar11 = *param_1;
          if ((uVar11 == 4) || (*(int *)((uVar11 & 0xfffffffffffffff8) + 0x400) == 4 && uVar10 < 10)
             ) {
LAB_ffffffff806cfaa0:
            func_0xffffffff80636470(uVar7);
          }
          else {
            if ((uVar11 & 2) == 0) {
              LOCK();
              uVar3 = *param_1;
              if (uVar11 == uVar3) {
                *param_1 = uVar11 | 2;
              }
              UNLOCK();
              if (uVar11 != uVar3) goto LAB_ffffffff806cfaa0;
            }
            lVar8 = func_0xffffffff806e71b0(puVar13);
            func_0xffffffff80636690(uVar7,*param_1 & 0xfffffffffffffff8,0);
            lVar9 = func_0xffffffff806e71b0(param_1 + -3);
            uStack_4c = uStack_4c + 1;
            lStack_60 = lVar9 + (lStack_60 - lVar8);
          }
        }
        goto LAB_ffffffff806cfaa8;
      }
      func_0xffffffff80a01050();
      func_0xffffffff80a01710
                (0xffffffff806cfd1f,&UNK_ffffffff814febe1,(long)*(short *)(uVar2 + 0x10a));
      sVar5 = *(short *)(uVar2 + 0x10a);
      uVar7 = 0x1f;
      goto LAB_ffffffff806cfd13;
    }
    *(int *)((long)param_1 + -0xc) = *(int *)((long)param_1 + -0xc) + 1;
    LOCK();
    *param_1 = *param_1 | 1;
    UNLOCK();
  }
LAB_ffffffff806cfcbe:
  if (___stack_chk_guard != lStack_38) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    UNRECOVERED_JUMPTABLE = (code *)invalidInstructionException();
    (*UNRECOVERED_JUMPTABLE)();
  }
  return;
LAB_ffffffff806cfcda:
  func_0xffffffff80a01050();
  func_0xffffffff80a01710(0xffffffff806cfcda,&UNK_ffffffff814febe1,(long)*(short *)(uVar2 + 0x10a));
  sVar5 = *(short *)(uVar2 + 0x10a);
  uVar7 = 0x23;
LAB_ffffffff806cfd13:
  func_0xffffffff80ec8050(uVar7,&UNK_ffffffff8157ce17,&UNK_ffffffff814febe1,(int)sVar5);
                    /* WARNING: Does not return */
  UNRECOVERED_JUMPTABLE = (code *)invalidInstructionException();
  (*UNRECOVERED_JUMPTABLE)();
}

