// mdbg_eccd70 @ ffffffff80eccd70  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/orbis_mdbg.c */

undefined8 mdbg_eccd70(long param_1,uint param_2)

{
  ulong *puVar1;
  uint *puVar2;
  long lVar3;
  long lVar4;
  long *plVar5;
  code *pcVar6;
  ulong uVar7;
  uint uVar8;
  uint uVar9;
  undefined8 uVar10;
  undefined8 local_48;
  undefined4 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (DAT_ffffffff837eb0c0 == 0) {
    uVar10 = 1;
    goto LAB_ffffffff80eccfb0;
  }
  FUN_ffffffff80cb6680
            (*(long *)(param_1 + 8),2,
             (long)*(int *)(param_1 + 0x9c) +
             ((ulong)*(uint *)(*(long *)(param_1 + 8) + 0xbc) << 0x20),param_2,0);
  puVar1 = (ulong *)(*(long *)(param_1 + 8) + 0x560);
  *puVar1 = *puVar1 | 0x4000;
  lVar3 = *(long *)(param_1 + 8);
  puVar2 = (uint *)(lVar3 + 0xb0);
  *puVar2 = *puVar2 | 0x800;
  kern_psignal(lVar3,0x11);
  FUN_ffffffff80ecb700(param_1,param_2);
  lVar3 = *(long *)(param_1 + 8);
  uVar9 = ~(uint)*(ulong *)(lVar3 + 0x560) & 1;
  if ((*(byte *)(param_1 + 0x529) & 1) == 0) {
    if (param_2 < 0x7f) {
      uVar8 = param_2 - 1;
      if (((*(uint *)(param_1 + 0x3b0 + (long)((int)uVar8 >> 5) * 4) >> (uVar8 & 0x1f) & 1) != 0) ||
         ((*(uint *)(*(long *)(lVar3 + 0xa8) + 0xc60 + (long)((int)uVar8 >> 5) * 4) &
          1 << (uVar8 & 0x1f)) != 0)) goto LAB_ffffffff80eccf7b;
    }
    if (((*(byte *)(param_1 + 0x3b0) & 0x20) == 0) &&
       (((*(byte *)(*(long *)(lVar3 + 0xa8) + 0xc60) & 0x20) == 0 &&
        (param_2 != 0xf && -1 < (short)param_2)))) {
      *(ulong *)(lVar3 + 0x560) = *(ulong *)(lVar3 + 0x560) | 0x800000;
    }
  }
  else {
    lVar4 = *(long *)(lVar3 + 0x568);
    if (param_2 == 0xa002830f) {
      uVar9 = 0;
    }
    if (lVar4 != 0) {
      microtime(&local_48);
      *(undefined4 *)(lVar4 + 0xb8) = local_40;
      *(undefined8 *)(lVar4 + 0xb0) = local_48;
    }
    for (plVar5 = *(long **)(lVar3 + 0x10); plVar5 != (long *)0x0; plVar5 = (long *)plVar5[2]) {
      uVar7 = plVar5[0xa5];
      if ((uVar7 & 0x100) != 0) {
        uVar7 = uVar7 & 0xfffffffffffffdff;
        plVar5[0xa5] = uVar7;
      }
      if ((char)uVar7 < '\0') {
        *(uint *)(plVar5 + 0x58) = *(uint *)(plVar5 + 0x58) | 1;
        thread_lock_flags_(plVar5,0,"W:/Build/J04018345/sys/freebsd/sys/kern/orbis_mdbg.c",0x6de);
        *(byte *)((long)plVar5 + 0xe5) = *(byte *)((long)plVar5 + 0xe5) | 0x80;
        spinlock_exit(*plVar5 + 0x18,0,0,0);
      }
      else {
        *(uint *)(plVar5 + 0x58) = *(uint *)(plVar5 + 0x58) & 0xfffffffe;
      }
    }
  }
LAB_ffffffff80eccf7b:
  uVar10 = 0;
  if (uVar9 != 0) {
    *(undefined8 *)(*(long *)(param_1 + 0x460) + 0x30) = 0;
    *(undefined8 *)(*(long *)(param_1 + 0x460) + 0x10) = 0;
    FUN_ffffffff80769ff0(param_1);
  }
LAB_ffffffff80eccfb0:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return uVar10;
}

