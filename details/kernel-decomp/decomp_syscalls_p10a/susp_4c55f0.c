// susp_4c55f0 @ ffffffff804c55f0  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/kern_suspend.c */

void susp_4c55f0(long param_1,long param_2)

{
  long lVar1;
  code *pcVar2;
  bool bVar3;
  bool bVar4;
  int iVar5;
  long lVar6;
  long *plVar7;
  int local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  long local_c8;
  long local_c0;
  long local_b8;
  long local_b0;
  undefined1 local_a8 [16];
  undefined4 local_98;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  long local_38;
  
  local_38 = __stack_chk_guard;
  bzero(local_a8,0x70);
  local_98 = 0x11;
  local_90 = 0;
  lVar6 = param_2 + 0x148;
  local_8c = *(undefined4 *)(*(long *)(param_1 + 8) + 0xbc);
  local_88 = *(undefined4 *)(*(long *)(param_1 + 0x140) + 8);
  mtx_lock_flags(lVar6,0,0,0);
  iVar5 = pcan_4b2a70(param_1,param_2,0x11);
  if (iVar5 == 0) {
    iVar5 = FUN_ffffffff80768800(param_2,0x11,local_a8);
    mtx_unlock_flags(lVar6,0,0,0);
    if (iVar5 == 0) {
      FUN_ffffffff80cf7160(&local_b8);
      lVar1 = param_2 + 0x38;
      local_e0 = -1;
      bVar3 = false;
      bVar4 = true;
      while( true ) {
        mtx_lock_flags(lVar6,0,0,0);
        spinlock_enter(lVar1,0,0,0);
        if (*(int *)(param_2 + 0xb48) < *(int *)(param_2 + 0x3a0)) {
          maybe___rw_wunlock_hard();
          FUN_ffffffff80a00f10(0xffffffff804c5afc);
          maybe_panic(0x13,"Invalid p_suspcount");
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
        if ((*(int *)(param_2 + 0xb48) == *(int *)(param_2 + 0x3a0)) ||
           ((*(uint *)(param_2 + 0xb0) & 0x2000) != 0)) break;
        if (bVar3) {
          for (plVar7 = *(long **)(param_2 + 0x10); plVar7 != (long *)0x0;
              plVar7 = (long *)plVar7[2]) {
            thread_lock_flags_(plVar7,0,"W:/Build/J04018345/sys/freebsd/sys/kern/kern_suspend.c",
                               0x16b);
            if ((*(byte *)(plVar7 + 0x1d) & 1) == 0) {
              iVar5 = *(int *)((long)plVar7 + 0x9c);
              if (local_e0 != iVar5) {
                printf("tid=%d, pid=%d, name=%s is not suspended\n",iVar5,
                       *(undefined4 *)(param_2 + 0xbc),(long)plVar7 + 0x294);
                local_e0 = iVar5;
              }
              spinlock_exit(*plVar7 + 0x18,0,0,0);
              break;
            }
            spinlock_exit(*plVar7 + 0x18,0,0,0);
          }
        }
        spinlock_exit(lVar1,0,0,0);
        mtx_unlock_flags(lVar6,0,0,0);
        local_d0 = 5000000;
        local_d8 = 0;
        do {
          iVar5 = kern_nanosleep(param_1,&local_d8,&local_d8);
        } while (iVar5 == 4);
        FUN_ffffffff80cf7160(&local_c8);
        local_c8 = local_c8 - local_b8;
        local_c0 = local_c0 - local_b0;
        if (local_c0 < 0) {
          local_c8 = local_c8 + -1;
          local_c0 = local_c0 + 1000000000;
        }
        if (1 < local_c8 && !bVar3) {
          bVar4 = false;
          printf("Wait pid=%d to suspend.\n");
          FUN_ffffffff80cf7160(&local_b8);
          bVar3 = true;
        }
      }
      if (!bVar4) {
        printf("pid=%d was suspended.\n",*(undefined4 *)(param_2 + 0xbc));
      }
      spinlock_exit(lVar1,0,0,0);
      FUN_ffffffff80c1cf40();
      FUN_ffffffff80cf7160(&local_b8);
      lVar1 = rdtsc();
      FUN_ffffffff80c1cf80();
      local_b8 = local_b8 - *(long *)(param_2 + 0xc90);
      local_b0 = local_b0 - *(long *)(param_2 + 0xc98);
      if (local_b0 < 0) {
        local_b8 = local_b8 + -1;
        local_b0 = local_b0 + 1000000000;
      }
      *(long *)(param_2 + 0xc98) = local_b0;
      *(long *)(param_2 + 0xc90) = local_b8;
      *(undefined1 *)(param_2 + 0xc80) = 1;
      *(long *)(param_2 + 0xcc0) = lVar1 - *(long *)(param_2 + 0xcc0);
      if (*(long *)(param_2 + 0xcc8) != 0) {
        *(long *)(param_2 + 0xcc8) = lVar1 - *(long *)(param_2 + 0xcc8);
      }
      mtx_unlock_flags(lVar6,0,0,0);
      lVar6 = eventhandler_find_list("process_suspend_phase0");
      if (lVar6 != 0) {
        iVar5 = *(int *)(lVar6 + 0xc);
        *(int *)(lVar6 + 0xc) = iVar5 + 1;
        plVar7 = *(long **)(lVar6 + 0x40);
        if (plVar7 != (long *)0x0) {
          do {
            if ((int)plVar7[2] != -1) {
              mtx_unlock_flags(lVar6 + 0x28,0,0,0);
              pcVar2 = (code *)plVar7[5];
              if (0x197 < ((ulong)((long)&LAB_ffffffff80470058 + -(long)pcVar2) >> 3 |
                          -(long)pcVar2 << 0x3d)) {
                acl_free(&DAT_ffffffff81cd5990,pcVar2);
              }
              (*pcVar2)(plVar7[3]);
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
      goto LAB_ffffffff804c56dd;
    }
  }
  else {
    mtx_unlock_flags(lVar6,0,0,0);
  }
  printf("WARNING: failed to deliver SIGSTOP to process 0x%x\n",*(undefined4 *)(param_2 + 0xbc));
LAB_ffffffff804c56dd:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return;
}

