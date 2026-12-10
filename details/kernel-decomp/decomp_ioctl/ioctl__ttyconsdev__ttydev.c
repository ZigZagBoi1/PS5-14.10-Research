// ioctl__ttyconsdev__ttydev @ ffffffff80839050  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: ttyconsdev_ioctl (cdevsw) */

int ioctl__ttyconsdev__ttydev
              (long param_1,long param_2,uint *param_3,undefined4 param_4,undefined8 param_5)

{
  long *plVar1;
  int iVar2;
  uint *puVar3;
  long lVar4;
  undefined8 *in_GS_OFFSET;
  
  plVar1 = *(long **)(param_1 + 0xa8);
  mtx_lock_flags(*plVar1 + 0x18,0,0,0);
  iVar2 = 6;
  if ((*(uint *)(plVar1 + 7) & 0x38) == 0 || (char)((*(uint *)(plVar1 + 7) & 0x40) >> 6) != '\0')
  goto LAB_ffffffff80839239;
  if (param_2 < 0x80017472) {
    if (((param_2 - 0x2000745eU < 0x1e) &&
        ((0x30030089UL >> (param_2 - 0x2000745eU & 0x3f) & 1) != 0)) || (param_2 - 0x2000740dU < 2))
    goto LAB_ffffffff8083911b;
  }
  else {
    if (param_2 < 0x80087467) {
      if ((param_2 != 0x80017472) && (param_2 != 0x80047410)) {
        lVar4 = 0x80047476;
        goto LAB_ffffffff80839116;
      }
    }
    else if (2 < param_2 - 0x802c7414U) {
      lVar4 = 0x80087467;
LAB_ffffffff80839116:
      if (param_2 != lVar4) goto LAB_ffffffff8083913c;
    }
LAB_ffffffff8083911b:
    iVar2 = FUN_ffffffff80836600(plVar1,*in_GS_OFFSET,0x16);
    if (iVar2 != 0) goto LAB_ffffffff80839239;
  }
LAB_ffffffff8083913c:
  if (param_2 - 0x802c7414U < 3) {
    puVar3 = (uint *)((long)plVar1 + 0x264);
    if ((*(uint *)(param_1 + 0x58) & 4) == 0) {
      puVar3 = (uint *)((long)plVar1 + 0x20c);
    }
    *param_3 = ~*puVar3 & *param_3 | *(uint *)(plVar1 + 0x34) & *puVar3;
    param_3[1] = ~puVar3[1] & param_3[1] | *(uint *)((long)plVar1 + 0x1a4) & puVar3[1];
    param_3[2] = ~puVar3[2] & param_3[2] | *(uint *)(plVar1 + 0x35) & puVar3[2];
    param_3[3] = ~puVar3[3] & param_3[3] | *(uint *)((long)plVar1 + 0x1ac) & puVar3[3];
    lVar4 = 0;
    do {
      if (*(char *)((long)puVar3 + lVar4 + 0x10) != '\0') {
        *(undefined1 *)((long)param_3 + lVar4 + 0x10) =
             *(undefined1 *)((long)plVar1 + lVar4 + 0x1b0);
      }
      lVar4 = lVar4 + 1;
    } while (lVar4 != 0x14);
    if (puVar3[9] != 0) {
      param_3[9] = *(uint *)((long)plVar1 + 0x1c4);
    }
    if (puVar3[10] != 0) {
      param_3[10] = *(uint *)(plVar1 + 0x39);
    }
  }
  iVar2 = FUN_ffffffff80837a80(plVar1,param_2,param_3,param_4,param_5);
LAB_ffffffff80839239:
  mtx_unlock_flags(*plVar1 + 0x18,0,0,0);
  return iVar2;
}

