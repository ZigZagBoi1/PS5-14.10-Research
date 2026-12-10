// evf_destroy_ddacb0 @ ffffffff80ddacb0  (PS5 kernel 14.22, Ghidra decompilation)


void evf_destroy_ddacb0(long param_1)

{
  long *plVar1;
  code *pcVar2;
  long *plVar3;
  
  mtx_lock_flags(param_1 + 0x20,0,0,0);
  if ((*(uint *)(param_1 + 0x48) & 0x1000) == 0) {
    *(uint *)(param_1 + 0x48) = *(uint *)(param_1 + 0x48) | 0x1000;
    plVar3 = *(long **)(param_1 + 0x38);
    while (plVar3 != (long *)0x0) {
      plVar1 = (long *)*plVar3;
      if (plVar1 == (long *)0x0) {
        if (*(long **)plVar3[1] != plVar3) goto LAB_ffffffff80ddad87;
        *(long **)(param_1 + 0x40) = (long *)plVar3[1];
      }
      else {
        if ((long *)plVar1[1] != plVar3) {
          maybe___rw_wunlock_hard();
          maybe_softdep_flushworklist
                    (0xffffffff80ddadc1,plVar3,*plVar3,*(undefined8 *)(*plVar3 + 8),plVar3);
          maybe_panic(0x27,
                      "Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                      ,plVar3,*plVar3,*(undefined8 *)(*plVar3 + 8),plVar3);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        if (*(long **)plVar3[1] != plVar3) {
LAB_ffffffff80ddad87:
          maybe___rw_wunlock_hard();
          FUN_ffffffff80a017c0
                    (0xffffffff80ddad87,plVar3,(undefined8 *)plVar3[1],*(undefined8 *)plVar3[1]);
          maybe_panic(0x2b,"Bad link in \"list\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                      plVar3,(undefined8 *)plVar3[1],*(undefined8 *)plVar3[1]);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        plVar1[1] = (long)plVar3[1];
      }
      *(long *)plVar3[1] = *plVar3;
      *(byte *)((long)plVar3 + 0x29) = *(byte *)((long)plVar3 + 0x29) | 2;
      *(undefined4 *)((long)plVar3 + 0x2c) = 1;
      plVar3 = plVar1;
    }
    cv_broadcastpri(param_1 + 0x28,0);
    if (*(int *)(param_1 + 0x4c) != 0) {
      do {
        maybe__cv_wait_sig(param_1 + 0x28,param_1 + 8,0);
      } while (*(int *)(param_1 + 0x4c) != 0);
    }
  }
  mtx_unlock_flags(param_1 + 0x20,0,0,0);
  return;
}

