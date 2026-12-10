// osem_cancel_e41c40 @ ffffffff80e41c40  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 osem_cancel_e41c40(long param_1,int param_2,undefined4 *param_3)

{
  long lVar1;
  code *pcVar2;
  long *plVar3;
  long *plVar4;
  undefined8 uVar5;
  long *plVar6;
  
  lVar1 = param_1 + 0x18;
  uVar5 = 0;
  mtx_lock_flags(lVar1,0,0,0);
  if ((*(byte *)(param_1 + 0x45) & 0x10) == 0) {
    if (*(int *)(param_1 + 0x4c) < param_2) {
      mtx_unlock_flags(lVar1,0,0,0);
      uVar5 = 0x16;
    }
    else {
      if (param_2 < 0) {
        param_2 = *(int *)(param_1 + 0x48);
      }
      *(int *)(param_1 + 0x40) = param_2;
      *param_3 = *(undefined4 *)(param_1 + 0x50);
      plVar4 = *(long **)(param_1 + 0x30);
      if (plVar4 != (long *)0x0) {
        plVar3 = (long *)*plVar4;
        plVar6 = plVar4;
        if ((long *)*plVar4 != (long *)0x0) {
          do {
            plVar4 = plVar3;
            if ((long *)plVar4[1] != plVar6) {
              maybe___rw_wunlock_hard();
              maybe_softdep_flushworklist
                        (0xffffffff80e41d6c,plVar6,*plVar6,*(undefined8 *)(*plVar6 + 8),plVar6);
              maybe_panic(0x17,
                          "Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                          ,plVar6,*plVar6,*(undefined8 *)(*plVar6 + 8),plVar6);
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
            if (*(long **)plVar6[1] != plVar6) goto LAB_ffffffff80e41daf;
            plVar4[1] = (long)plVar6[1];
            *(long *)plVar6[1] = *plVar6;
            *(undefined8 *)((long)plVar6 + 0x1c) = 0x100000055;
            plVar3 = (long *)*plVar4;
            plVar6 = plVar4;
          } while ((long *)*plVar4 != (long *)0x0);
        }
        if (*(long **)plVar4[1] != plVar4) {
          plVar6 = plVar4;
LAB_ffffffff80e41daf:
          maybe___rw_wunlock_hard();
          FUN_ffffffff80a017c0
                    (0xffffffff80e41daf,plVar6,(undefined8 *)plVar6[1],*(undefined8 *)plVar6[1]);
          maybe_panic(0x1b,"Bad link in \"list\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                      plVar6,(undefined8 *)plVar6[1],*(undefined8 *)plVar6[1]);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        *(undefined8 **)(param_1 + 0x38) = (undefined8 *)plVar4[1];
        *(long *)plVar4[1] = *plVar4;
        *(undefined8 *)((long)plVar4 + 0x1c) = 0x100000055;
      }
      uVar5 = 0;
      cv_broadcastpri(param_1 + 0x20,0);
      mtx_unlock_flags(lVar1,0,0,0);
    }
  }
  else {
    mtx_unlock_flags(lVar1,0,0,0);
    *param_3 = 0;
  }
  return uVar5;
}

