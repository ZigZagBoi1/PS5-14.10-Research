// id_enumerate @ ffffffff805a23e0  (PS5 kernel 14.22, Ghidra decompilation)


int id_enumerate(long param_1,short param_2,long param_3,uint param_4,undefined4 *param_5)

{
  int iVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  undefined4 uVar5;
  ulong uVar6;
  ulong uVar7;
  int iVar8;
  
  iVar8 = 0;
  mtx_lock_flags(param_1 + 0x218,0,0,0);
  iVar1 = *(int *)(param_1 + 0x220);
  uVar5 = 0;
  if (0 < iVar1 << 7) {
    iVar8 = 0;
    uVar2 = 0;
    uVar6 = 0;
    do {
      lVar3 = *(long *)(param_1 + (ulong)(uVar2 >> 7) * 8);
      uVar4 = (ulong)((uVar2 & 0x7f) * 0x30);
      uVar7 = uVar6;
      if ((*(short *)(lVar3 + 0x26 + uVar4) == 3) &&
         (lVar3 = lVar3 + uVar4, *(short *)(lVar3 + 0x20) == param_2)) {
        iVar8 = iVar8 + 1;
        if ((ulong)((long)iVar8 * 4) <= (ulong)param_4) {
          uVar7 = (ulong)((int)uVar6 + 1);
          *(uint *)(param_3 + uVar6 * 4) = (*(int *)(lVar3 + 0x28) << 0xd | uVar2) & 0xffff;
          iVar1 = *(int *)(param_1 + 0x220);
        }
      }
      uVar5 = (undefined4)uVar7;
      uVar2 = uVar2 + 1;
      uVar6 = uVar7;
    } while ((int)uVar2 < iVar1 * 0x80);
  }
  mtx_unlock_flags(param_1 + 0x218,0,0,0);
  if (param_5 != (undefined4 *)0x0) {
    *param_5 = uVar5;
  }
  return iVar8;
}

