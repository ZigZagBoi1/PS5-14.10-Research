// susp_4c5240 @ ffffffff804c5240  (PS5 kernel 14.22, Ghidra decompilation)


void susp_4c5240(undefined8 param_1,long param_2)

{
  int *piVar1;
  short sVar2;
  code *pcVar3;
  short sVar4;
  int iVar5;
  long lVar6;
  long *plVar7;
  undefined8 *puVar8;
  undefined8 local_68;
  undefined8 local_60;
  long local_58;
  long local_50;
  long local_48;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  FUN_ffffffff80cf7160(&local_48);
  lVar6 = eventhandler_find_list("process_suspend_phase1_start");
  if (lVar6 != 0) {
    iVar5 = *(int *)(lVar6 + 0xc);
    *(int *)(lVar6 + 0xc) = iVar5 + 1;
    plVar7 = *(long **)(lVar6 + 0x40);
    if (plVar7 != (long *)0x0) {
      do {
        if ((int)plVar7[2] != -1) {
          mtx_unlock_flags(lVar6 + 0x28,0,0,0);
          pcVar3 = (code *)plVar7[5];
          if (0x197 < ((ulong)((long)&LAB_ffffffff80470058 + -(long)pcVar3) >> 3 |
                      -(long)pcVar3 << 0x3d)) {
            acl_free(&DAT_ffffffff81cd5930,pcVar3);
          }
          (*pcVar3)(plVar7[3]);
          mtx_lock_flags(lVar6 + 0x28,0,0);
        }
        plVar7 = (long *)*plVar7;
      } while (plVar7 != (long *)0x0);
      iVar5 = *(int *)(lVar6 + 0xc) + -1;
    }
    *(int *)(lVar6 + 0xc) = iVar5;
    if (iVar5 == 0) {
      eventhandler_prune_list(lVar6);
    }
    mtx_unlock_flags(lVar6 + 0x28,0,0,0);
  }
  sVar4 = 0;
  while( true ) {
    local_60 = 5000000;
    local_68 = 0;
    do {
      iVar5 = kern_nanosleep(param_1,&local_68,&local_68);
    } while (iVar5 == 4);
    lVar6 = eventhandler_find_list("process_suspend_phase1_end");
    if (lVar6 != 0) {
      *(int *)(lVar6 + 0xc) = *(int *)(lVar6 + 0xc) + 1;
      critical_enter();
      for (puVar8 = *(undefined8 **)(lVar6 + 0x40); puVar8 != (undefined8 *)0x0;
          puVar8 = (undefined8 *)*puVar8) {
        if (*(int *)(puVar8 + 2) != -1) {
          pcVar3 = (code *)puVar8[5];
          if (0x197 < ((ulong)((long)&LAB_ffffffff80470058 + -(long)pcVar3) >> 3 |
                      -(long)pcVar3 << 0x3d)) {
            acl_free(&DAT_ffffffff81cd5950,pcVar3);
          }
          (*pcVar3)(puVar8[3]);
        }
      }
      critical_exit();
      piVar1 = (int *)(lVar6 + 0xc);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 == 0) {
        eventhandler_prune_list(lVar6);
      }
      mtx_unlock_flags(lVar6 + 0x28,0,0,0);
    }
    if (*(char *)(param_2 + 0xc7c) == '\0') break;
    FUN_ffffffff80cf7160(&local_58);
    local_58 = local_58 - local_48;
    local_50 = local_50 - local_40;
    if (local_50 < 0) {
      local_58 = local_58 + -1;
      local_50 = local_50 + 1000000000;
    }
    if ((1 < local_58) && (sVar2 = *(short *)(param_2 + 0xc7e), sVar4 != sVar2)) {
      printf("Suspend pid=%d phse1 is postponed : %#x.\n",*(undefined4 *)(param_2 + 0xbc),sVar2);
      FUN_ffffffff80cf7160(&local_48);
      sVar4 = sVar2;
    }
    *(undefined1 *)(param_2 + 0xc7c) = 0;
    *(undefined2 *)(param_2 + 0xc7e) = 0;
    lVar6 = eventhandler_find_list("process_suspend_phase1_main");
    if (lVar6 != 0) {
      iVar5 = *(int *)(lVar6 + 0xc);
      *(int *)(lVar6 + 0xc) = iVar5 + 1;
      plVar7 = *(long **)(lVar6 + 0x40);
      if (plVar7 != (long *)0x0) {
        do {
          if ((int)plVar7[2] != -1) {
            mtx_unlock_flags(lVar6 + 0x28,0,0,0);
            pcVar3 = (code *)plVar7[5];
            if (0x197 < ((ulong)((long)&LAB_ffffffff80470058 + -(long)pcVar3) >> 3 |
                        -(long)pcVar3 << 0x3d)) {
              acl_free(&DAT_ffffffff81cd5970,pcVar3);
            }
            (*pcVar3)(plVar7[3]);
            mtx_lock_flags(lVar6 + 0x28,0,0);
          }
          plVar7 = (long *)*plVar7;
        } while (plVar7 != (long *)0x0);
        iVar5 = *(int *)(lVar6 + 0xc) + -1;
      }
      *(int *)(lVar6 + 0xc) = iVar5;
      if (iVar5 == 0) {
        eventhandler_prune_list(lVar6);
      }
      mtx_unlock_flags(lVar6 + 0x28,0,0,0);
    }
  }
  if (sVar4 != 0) {
    printf("Suspend pid=%d phase1 done\n",*(undefined4 *)(param_2 + 0xbc));
  }
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return;
}

