// osem_post_e41ac0 @ ffffffff80e41ac0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 osem_post_e41ac0(long param_1,int param_2)

{
  long *plVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  undefined8 uVar5;
  long *plVar6;
  
  mtx_lock_flags(param_1 + 0x18,0,0,0);
  if ((*(byte *)(param_1 + 0x45) & 0x10) == 0) {
    uVar5 = 0x16;
    iVar4 = *(int *)(param_1 + 0x40) + param_2;
    if ((iVar4 < 0) || (*(int *)(param_1 + 0x4c) < iVar4)) goto LAB_ffffffff80e41ba2;
    *(int *)(param_1 + 0x40) = iVar4;
    if (0 < param_2) {
      plVar6 = *(long **)(param_1 + 0x30);
      do {
        if ((plVar6 == (long *)0x0) || (iVar4 < (int)plVar6[3])) break;
        plVar1 = (long *)*plVar6;
        *(int *)(param_1 + 0x40) = iVar4 - (int)plVar6[3];
        lVar2 = *plVar6;
        if (lVar2 == 0) {
          if (*(long **)plVar6[1] != plVar6) goto LAB_ffffffff80e41bc2;
          *(undefined8 **)(param_1 + 0x38) = (undefined8 *)plVar6[1];
        }
        else {
          if (*(long **)(lVar2 + 8) != plVar6) {
            maybe___rw_wunlock_hard();
            maybe_softdep_flushworklist
                      (0xffffffff80e41bfc,plVar6,*plVar6,*(undefined8 *)(*plVar6 + 8),plVar6);
            maybe_panic(0xf,
                        "Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                        ,plVar6,*plVar6,*(undefined8 *)(*plVar6 + 8),plVar6);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
          if (*(long **)plVar6[1] != plVar6) {
LAB_ffffffff80e41bc2:
            maybe___rw_wunlock_hard();
            FUN_ffffffff80a017c0
                      (0xffffffff80e41bc2,plVar6,(undefined8 *)plVar6[1],*(undefined8 *)plVar6[1]);
            maybe_panic(0x13,"Bad link in \"list\", elm != prev->next, elm=%p prev=%p prev->next=%p"
                        ,plVar6,(undefined8 *)plVar6[1],*(undefined8 *)plVar6[1]);
                    /* WARNING: Does not return */
            pcVar3 = (code *)invalidInstructionException();
            (*pcVar3)();
          }
          *(undefined8 **)(lVar2 + 8) = (undefined8 *)plVar6[1];
        }
        *(long *)plVar6[1] = *plVar6;
        *(undefined4 *)(plVar6 + 4) = 1;
        FUN_ffffffff8094cd00(param_1 + 0x20,plVar6[2]);
        iVar4 = *(int *)(param_1 + 0x40);
        plVar6 = plVar1;
      } while (0 < iVar4);
    }
  }
  uVar5 = 0;
LAB_ffffffff80e41ba2:
  mtx_unlock_flags(param_1 + 0x18,0,0,0);
  return uVar5;
}

