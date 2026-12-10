// dyn_copyrel_d53600 @ ffffffff80d53600  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: C:lone-identifier | other evidence: check_copy_relocations (C:lone-identifier) */

undefined8 dyn_copyrel_d53600(undefined8 param_1,long param_2)

{
  ulong uVar1;
  long lVar2;
  int iVar3;
  long lVar4;
  
  uVar1 = *(ulong *)(*(long *)(param_2 + 0x148) + 0x60);
  if ((uVar1 != 0) && (lVar2 = *(long *)(*(long *)(param_2 + 0x148) + 0x58), lVar2 != 0)) {
    iVar3 = 1;
    lVar4 = lVar2;
    do {
      if (*(int *)(lVar4 + 8) == 5) {
        FUN_ffffffff80d4aa10
                  ("check_copy_relocations",0x17cb,"ERROR","R_X86_64_COPY found in %s\n",
                   *(undefined8 *)(param_2 + 8));
        return 0x16;
      }
      if (uVar1 <= (ulong)((long)iVar3 * 0x18)) {
        return 0;
      }
      lVar4 = (long)iVar3 * 0x18 + lVar2;
      iVar3 = iVar3 + 1;
    } while (lVar4 != 0);
  }
  return 0;
}

