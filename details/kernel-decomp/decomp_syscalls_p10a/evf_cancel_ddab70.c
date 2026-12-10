// evf_cancel_ddab70 @ ffffffff80ddab70  (PS5 kernel 14.22, Ghidra decompilation)


undefined4 evf_cancel_ddab70(undefined8 *param_1,undefined8 param_2)

{
  long *plVar1;
  code *pcVar2;
  long *plVar3;
  undefined4 uVar4;
  
  uVar4 = 0;
  mtx_lock_flags(param_1 + 4,0,0,0);
  if ((*(byte *)((long)param_1 + 0x49) & 0x10) == 0) {
    *param_1 = param_2;
    uVar4 = *(undefined4 *)((long)param_1 + 0x4c);
    plVar3 = (long *)param_1[7];
    while (plVar3 != (long *)0x0) {
      plVar1 = (long *)*plVar3;
      if (plVar1 == (long *)0x0) {
        if (*(long **)plVar3[1] != plVar3) goto LAB_ffffffff80ddac30;
        param_1[8] = (undefined8 *)plVar3[1];
      }
      else {
        if ((long *)plVar1[1] != plVar3) {
          maybe___rw_wunlock_hard();
          maybe_softdep_flushworklist
                    (0xffffffff80ddac6a,plVar3,*plVar3,*(undefined8 *)(*plVar3 + 8),plVar3);
          maybe_panic(0x1f,
                      "Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                      ,plVar3,*plVar3,*(undefined8 *)(*plVar3 + 8),plVar3);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        if (*(long **)plVar3[1] != plVar3) {
LAB_ffffffff80ddac30:
          maybe___rw_wunlock_hard();
          FUN_ffffffff80a017c0
                    (0xffffffff80ddac30,plVar3,(undefined8 *)plVar3[1],*(undefined8 *)plVar3[1]);
          maybe_panic(0x23,"Bad link in \"list\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                      plVar3,(undefined8 *)plVar3[1],*(undefined8 *)plVar3[1]);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        plVar1[1] = (long)plVar3[1];
      }
      *(long *)plVar3[1] = *plVar3;
      *(byte *)((long)plVar3 + 0x29) = *(byte *)((long)plVar3 + 0x29) | 1;
      *(undefined4 *)((long)plVar3 + 0x2c) = 1;
      plVar3 = plVar1;
    }
    cv_broadcastpri(param_1 + 5,0);
  }
  mtx_unlock_flags(param_1 + 4,0,0,0);
  return uVar4;
}

