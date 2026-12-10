// osem_destroy_e41df0 @ ffffffff80e41df0  (PS5 kernel 14.22, Ghidra decompilation)


void osem_destroy_e41df0(long param_1)

{
  int iVar1;
  code *pcVar2;
  long *plVar3;
  long *plVar4;
  long *plVar5;
  
  mtx_lock_flags(param_1 + 0x18,0,0,0);
  if ((*(uint *)(param_1 + 0x44) & 0x1000) == 0) {
    *(uint *)(param_1 + 0x44) = *(uint *)(param_1 + 0x44) | 0x1000;
    plVar4 = *(long **)(param_1 + 0x30);
    if (plVar4 != (long *)0x0) {
      plVar3 = (long *)*plVar4;
      plVar5 = plVar4;
      if ((long *)*plVar4 != (long *)0x0) {
        do {
          plVar4 = plVar3;
          if ((long *)plVar4[1] != plVar5) {
            maybe___rw_wunlock_hard();
            maybe_softdep_flushworklist
                      (0xffffffff80e41eec,plVar5,*plVar5,*(undefined8 *)(*plVar5 + 8),plVar5);
            maybe_panic(0x1f,
                        "Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                        ,plVar5,*plVar5,*(undefined8 *)(*plVar5 + 8),plVar5);
                    /* WARNING: Does not return */
            pcVar2 = (code *)invalidInstructionException();
            (*pcVar2)();
          }
          if (*(long **)plVar5[1] != plVar5) goto LAB_ffffffff80e41f2f;
          plVar4[1] = (long)plVar5[1];
          *(long *)plVar5[1] = *plVar5;
          *(undefined8 *)((long)plVar5 + 0x1c) = 0x10000000d;
          plVar3 = (long *)*plVar4;
          plVar5 = plVar4;
        } while ((long *)*plVar4 != (long *)0x0);
      }
      if (*(long **)plVar4[1] != plVar4) {
        plVar5 = plVar4;
LAB_ffffffff80e41f2f:
        maybe___rw_wunlock_hard();
        FUN_ffffffff80a017c0
                  (0xffffffff80e41f2f,plVar5,(undefined8 *)plVar5[1],*(undefined8 *)plVar5[1]);
        maybe_panic(0x23,"Bad link in \"list\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                    plVar5,(undefined8 *)plVar5[1],*(undefined8 *)plVar5[1]);
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      *(undefined8 **)(param_1 + 0x38) = (undefined8 *)plVar4[1];
      *(long *)plVar4[1] = *plVar4;
      *(undefined8 *)((long)plVar4 + 0x1c) = 0x10000000d;
    }
    cv_broadcastpri(param_1 + 0x20,0);
    iVar1 = *(int *)(param_1 + 0x50);
    while (iVar1 != 0) {
      maybe__cv_wait_sig(param_1 + 0x20,param_1,0);
      iVar1 = *(int *)(param_1 + 0x50);
    }
  }
  mtx_unlock_flags(param_1 + 0x18,0,0,0);
  return;
}

