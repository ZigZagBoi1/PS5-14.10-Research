// sys_dup @ ffffffff80937b40  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Removing unreachable block (ram,0xffffffff80937970) */
/* WARNING: Removing unreachable block (ram,0xffffffff80937995) */
/* WARNING: Removing unreachable block (ram,0xffffffff8093799b) */
/* WARNING: Removing unreachable block (ram,0xffffffff809379a5) */
/* WARNING: Removing unreachable block (ram,0xffffffff809379a8) */
/* WARNING: Removing unreachable block (ram,0xffffffff809379ad) */
/* WARNING: Removing unreachable block (ram,0xffffffff809379c0) */
/* WARNING: Removing unreachable block (ram,0xffffffff80937983) */
/* WARNING: Removing unreachable block (ram,0xffffffff80937958) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong sys_dup(long param_1,uint *param_2)

{
  int *piVar1;
  long lVar2;
  undefined8 *puVar3;
  uint uVar4;
  long *plVar5;
  long lVar6;
  code *pcVar7;
  int iVar8;
  uint uVar9;
  uint uVar10;
  undefined8 uVar11;
  ulong uVar12;
  long lVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  int iStack_3c;
  long lStack_38;
  
  uVar12 = func_0xffffffff80d079b0();
  if ((int)uVar12 != 0) {
    return uVar12;
  }
  uVar4 = *param_2;
  lStack_38 = ___stack_chk_guard;
  iStack_3c = 0;
  if ((int)uVar4 < 0) {
    uVar12 = 9;
  }
  else {
    plVar5 = *(long **)(*(long *)(param_1 + 8) + 0x48);
    uVar9 = func_0xffffffff806ab330(param_1,8);
    uVar10 = _DAT_ffffffff83b60428;
    if (uVar9 < _DAT_ffffffff83b60428) {
      uVar10 = uVar9;
    }
    if ((int)uVar10 < 1) {
      uVar12 = 9;
    }
    else {
      func_0xffffffff80e78f30(plVar5 + 8,0,0,0);
      uVar10 = 9;
      if (((int)uVar4 <= (int)plVar5[5]) &&
         (lVar15 = (ulong)uVar4 * 0x30, *(long *)(*plVar5 + 8 + lVar15) != 0)) {
        if ((uVar4 | 2) == 0) {
          *(ulong *)(param_1 + 0x408) = (ulong)uVar4;
          uVar10 = 0;
        }
        else {
          uVar10 = func_0xffffffff809392e0(param_1,0,&iStack_3c);
          iVar8 = iStack_3c;
          if (uVar10 == 0) {
            lVar2 = *plVar5 + 8 + lVar15;
            lVar13 = (long)iStack_3c;
            LOCK();
            piVar1 = (int *)(*(long *)(*plVar5 + 8 + lVar15) + 0x28);
            *piVar1 = *piVar1 + 1;
            UNLOCK();
            lVar16 = *plVar5;
            lVar14 = lVar13 * 0x30;
            lVar6 = *(long *)(lVar16 + 8 + lVar14);
            lVar15 = lVar16 + 8 + lVar14;
            uVar12 = *(ulong *)(lVar16 + 0x20 + lVar14);
            puVar3 = (undefined8 *)(lVar16 + 0x10 + lVar14);
            if (uVar12 < ((ulong)_DAT_ffffffff83e2ef80 | 0xfffffffffffffe00) << 0x1e) {
              free(uVar12,0xffffffff82445af0);
            }
            bzero(puVar3,0x20);
            func_0xffffffff80460ce0(lVar15,lVar2,0x2c);
            puVar3[3] = *(undefined8 *)(lVar2 + 0x20);
            puVar3[2] = *(undefined8 *)(lVar2 + 0x18);
            uVar11 = *(undefined8 *)(lVar2 + 8);
            puVar3[1] = *(undefined8 *)(lVar2 + 0x10);
            *puVar3 = uVar11;
            if (*(long *)(lVar2 + 0x18) != 0) {
              lVar16 = (long)*(short *)(lVar2 + 0x20) << 3;
              uVar11 = malloc(lVar16,0xffffffff82445af0,2);
              *(undefined8 *)(lVar15 + 0x18) = uVar11;
              bcopy(*(undefined8 *)(lVar2 + 0x18),uVar11,lVar16);
            }
            *(byte *)(lVar15 + 0x28) = *(byte *)(lVar2 + 0x28) & 0xfe;
            *(long *)(param_1 + 0x408) = lVar13;
            if (lVar6 != 0) {
              func_0xffffffff80939650(plVar5,iVar8);
              uVar12 = 0;
              goto LAB_ffffffff80937b19;
            }
            uVar10 = 0;
          }
        }
      }
      uVar12 = (ulong)uVar10;
      func_0xffffffff80e798b0(plVar5 + 8,0,0);
    }
  }
LAB_ffffffff80937b19:
  if (___stack_chk_guard != lStack_38) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar7 = (code *)invalidInstructionException();
    (*pcVar7)();
  }
  return uVar12;
}

