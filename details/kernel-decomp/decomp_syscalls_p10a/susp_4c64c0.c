// susp_4c64c0 @ ffffffff804c64c0  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/kern_suspend.c (inferred from neighbours) */

void susp_4c64c0(undefined8 param_1,long param_2)

{
  short sVar1;
  code *pcVar2;
  short sVar3;
  int iVar4;
  long lVar5;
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
  lVar5 = eventhandler_find_list("process_resume_phase1_start");
  if (lVar5 != 0) {
    iVar4 = *(int *)(lVar5 + 0xc);
    *(int *)(lVar5 + 0xc) = iVar4 + 1;
    plVar6 = *(long **)(lVar5 + 0x40);
    if (plVar6 != (long *)0x0) {
      do {
        if ((int)plVar6[2] != -1) {
          mtx_unlock_flags(lVar5 + 0x28,0,0,0);
          pcVar2 = (code *)plVar6[5];
          if (0x197 < ((ulong)((long)&LAB_ffffffff80470058 + -(long)pcVar2) >> 3 |
                      -(long)pcVar2 << 0x3d)) {
            acl_free(&DAT_ffffffff81cd59b0,pcVar2);
          }
          (*pcVar2)(plVar6[3]);
          mtx_lock_flags(lVar5 + 0x28,0,0);
        }
        plVar6 = (long *)*plVar6;
      } while (plVar6 != (long *)0x0);
      iVar4 = *(int *)(lVar5 + 0xc) + -1;
    }
    *(int *)(lVar5 + 0xc) = iVar4;
    if (iVar4 == 0) {
      eventhandler_prune_list(lVar5);
    }
    mtx_unlock_flags(lVar5 + 0x28,0,0,0);
  }
  sVar3 = 0;
  while( true ) {
    local_60 = 5000000;
    local_68 = 0;
    do {
      iVar4 = kern_nanosleep(param_1,&local_68,&local_68);
    } while (iVar4 == 4);
    lVar5 = eventhandler_find_list("process_resume_phase1_end");
    if (lVar5 != 0) {
      iVar4 = *(int *)(lVar5 + 0xc);
      *(int *)(lVar5 + 0xc) = iVar4 + 1;
      plVar6 = *(long **)(lVar5 + 0x40);
      if (plVar6 != (long *)0x0) {
        do {
          if ((int)plVar6[2] != -1) {
            mtx_unlock_flags(lVar5 + 0x28,0,0,0);
            pcVar2 = (code *)plVar6[5];
            if (0x197 < ((ulong)((long)&LAB_ffffffff80470058 + -(long)pcVar2) >> 3 |
                        -(long)pcVar2 << 0x3d)) {
              acl_free(&DAT_ffffffff81cd59d0,pcVar2);
            }
            (*pcVar2)(plVar6[3]);
            mtx_lock_flags(lVar5 + 0x28,0,0);
          }
          plVar6 = (long *)*plVar6;
        } while (plVar6 != (long *)0x0);
        iVar4 = *(int *)(lVar5 + 0xc) + -1;
      }
      *(int *)(lVar5 + 0xc) = iVar4;
      if (iVar4 == 0) {
        eventhandler_prune_list(lVar5);
      }
      mtx_unlock_flags(lVar5 + 0x28,0,0,0);
    }
    if (*(char *)(param_2 + 0xc7c) == '\0') break;
    FUN_ffffffff80cf7160(&local_58);
    local_58 = local_58 - local_48;
    local_50 = local_50 - local_40;
    if (local_50 < 0) {
      local_58 = local_58 + -1;
      local_50 = local_50 + 1000000000;
    }
    if ((1 < local_58) && (sVar1 = *(short *)(param_2 + 0xc7e), sVar3 != sVar1)) {
      printf("Resume pid=%d phase1 is postponed : %#x.\n",*(undefined4 *)(param_2 + 0xbc),sVar1);
      FUN_ffffffff80cf7160(&local_48);
      sVar3 = sVar1;
    }
    *(undefined1 *)(param_2 + 0xc7c) = 0;
    *(undefined2 *)(param_2 + 0xc7e) = 0;
  }
  if (sVar3 != 0) {
    printf("Resume pid=%d phase1 done\n",*(undefined4 *)(param_2 + 0xbc));
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return;
}

