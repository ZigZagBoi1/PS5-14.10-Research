// gpo_8743d0 @ ffffffff808743d0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 gpo_8743d0(uint param_1)

{
  long lVar1;
  char cVar2;
  long lVar3;
  long lVar4;
  uint uVar5;
  undefined8 uVar6;
  
  lVar4 = DAT_ffffffff83a6a7e0;
  if (DAT_ffffffff83a6a7e0 == 0) {
    uVar6 = 6;
  }
  else {
    lVar1 = DAT_ffffffff83a6a7e0 + 0x28;
    cVar2 = (&DAT_ffffffff815f1820)[param_1 & 0xf];
    mtx_lock_flags(lVar1,0,0,0);
    lVar3 = *(long *)(*(long *)(lVar4 + 8) + 0x10);
    uVar5 = (uint)(byte)(cVar2 << 4 | (&DAT_ffffffff815f1820)[param_1 >> 4 & 0xf]);
    if (*(long *)(*(long *)(lVar4 + 8) + 8) == 0) {
      out((short)lVar3 + 0x5310,uVar5);
    }
    else {
      *(uint *)(lVar3 + 0x25310) = uVar5;
    }
    uVar6 = 0;
    mtx_unlock_flags(lVar1,0,0,0);
  }
  return uVar6;
}

