// susp_4c4fe0 @ ffffffff804c4fe0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: C:lone-identifier | other evidence: process_suspend_phase1_gc (C:lone-identifier) */

void susp_4c4fe0(undefined8 param_1,long param_2)

{
  short sVar1;
  code *pcVar2;
  short sVar3;
  long lVar4;
  int iVar5;
  long *plVar6;
  undefined8 local_68;
  undefined8 local_60;
  long local_58;
  long local_50;
  long local_48;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  FUN_ffffffff80cf7160(&local_48);
  sVar3 = 0;
LAB_ffffffff804c5020:
  do {
    *(undefined1 *)(param_2 + 0xc7c) = 0;
    *(undefined2 *)(param_2 + 0xc7e) = 0;
    lVar4 = eventhandler_find_list("process_suspend_phase1_gc");
    if (lVar4 != 0) {
      iVar5 = *(int *)(lVar4 + 0xc);
      *(int *)(lVar4 + 0xc) = iVar5 + 1;
      plVar6 = *(long **)(lVar4 + 0x40);
      if (plVar6 != (long *)0x0) {
        do {
          if ((int)plVar6[2] != -1) {
            mtx_unlock_flags(lVar4 + 0x28,0,0,0);
            pcVar2 = (code *)plVar6[5];
            if (0x197 < ((ulong)((long)&LAB_ffffffff80470058 + -(long)pcVar2) >> 3 |
                        -(long)pcVar2 << 0x3d)) {
              acl_free(&DAT_ffffffff81cd5910,pcVar2);
            }
            (*pcVar2)(plVar6[3]);
            mtx_lock_flags(lVar4 + 0x28,0,0);
          }
          plVar6 = (long *)*plVar6;
        } while (plVar6 != (long *)0x0);
        iVar5 = *(int *)(lVar4 + 0xc) + -1;
      }
      *(int *)(lVar4 + 0xc) = iVar5;
      if (iVar5 == 0) {
        eventhandler_prune_list();
      }
      mtx_unlock_flags(lVar4 + 0x28,0,0,0);
    }
    if (*(char *)(param_2 + 0xc7c) == '\0') {
      if (sVar3 != 0) {
        printf("Suspend pid=%d phase1 GC done\n",*(undefined4 *)(param_2 + 0xbc));
      }
      mtx_lock_flags(param_2 + 0x148,0,0,0);
      *(undefined1 *)(param_2 + 0x3e0) = 2;
      mtx_unlock_flags(param_2 + 0x148,0,0,0);
      if (__stack_chk_guard != local_38) {
        __stack_chk_fail();
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      return;
    }
    local_60 = 5000000;
    local_68 = 0;
    do {
      iVar5 = kern_nanosleep(param_1,&local_68,&local_68);
    } while (iVar5 == 4);
    FUN_ffffffff80cf7160(&local_58);
    local_58 = local_58 - local_48;
    local_50 = local_50 - local_40;
    if (local_50 < 0) goto LAB_ffffffff804c5170;
  } while (local_58 < 2);
  goto LAB_ffffffff804c518c;
LAB_ffffffff804c5170:
  local_58 = local_58 + -1;
  local_50 = local_50 + 1000000000;
  if (1 < local_58) {
LAB_ffffffff804c518c:
    sVar1 = *(short *)(param_2 + 0xc7e);
    if (sVar3 != sVar1) {
      printf("Suspend pid=%d phse1 GC is postponed : %#x.\n",*(undefined4 *)(param_2 + 0xbc),sVar1);
      FUN_ffffffff80cf7160(&local_48);
      sVar3 = sVar1;
    }
  }
  goto LAB_ffffffff804c5020;
}

