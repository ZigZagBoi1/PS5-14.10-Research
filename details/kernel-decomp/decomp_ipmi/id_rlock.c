// id_rlock @ ffffffff805a2ad0  (PS5 kernel 14.22, Ghidra decompilation)


long id_rlock(long param_1,uint param_2,uint param_3,undefined8 *param_4)

{
  long lVar1;
  short sVar2;
  long lVar3;
  ulong uVar4;
  ulong uVar5;
  long *plVar6;
  uint uVar7;
  ulong *in_GS_OFFSET;
  
  if (param_2 < 0x10000) {
    lVar1 = param_1 + 0x218;
    uVar7 = param_2 & 0x1fff;
    mtx_lock_flags(lVar1,0,0,0);
    if ((int)uVar7 <= *(int *)(param_1 + 0x220) * 0x80 + -1) {
      uVar5 = (ulong)((param_2 & 0x7f) * 0x30);
      do {
        lVar3 = *(long *)(param_1 + (ulong)(uVar7 >> 7) * 8);
        if (((((*(uint *)(lVar3 + 0x28 + uVar5) & 7) << 0xd | uVar7) != param_2) ||
            (plVar6 = (long *)(lVar3 + uVar5), *(short *)((long)plVar6 + 0x26) != 3)) ||
           ((param_3 != 0xffffffff && (param_3 != *(ushort *)(plVar6 + 4))))) break;
        uVar4 = *in_GS_OFFSET;
        plVar6[3] = uVar4;
        mtx_unlock_flags(lVar1,0,0,0);
        FUN_ffffffff80e78770(*plVar6,0,0,0);
        mtx_lock_flags(lVar1,0,0,0);
        if (plVar6[3] == uVar4) {
          sVar2 = *(short *)((long)plVar6 + 0x26);
          mtx_unlock_flags(lVar1,0,0,0);
          if ((sVar2 == 3) && (plVar6[2] != 0)) {
            *param_4 = plVar6;
            return plVar6[2];
          }
          lVar1 = *plVar6;
          if ((*(ulong *)(lVar1 + 0x18) & 0xfffffffffffffff1) == uVar4) {
            FUN_ffffffff80e798b0(lVar1,0,0);
            return 0;
          }
          FUN_ffffffff80e79700(lVar1,0,0);
          return 0;
        }
        mtx_unlock_flags(lVar1,0,0,0);
        if ((*(ulong *)(*plVar6 + 0x18) & 0xfffffffffffffff1) == uVar4) {
          FUN_ffffffff80e798b0();
        }
        else {
          FUN_ffffffff80e79700(*plVar6,0,0);
        }
        mtx_lock_flags(lVar1,0,0,0);
      } while ((int)uVar7 <= *(int *)(param_1 + 0x220) * 0x80 + -1);
    }
    mtx_unlock_flags(lVar1,0,0,0);
  }
  return 0;
}

