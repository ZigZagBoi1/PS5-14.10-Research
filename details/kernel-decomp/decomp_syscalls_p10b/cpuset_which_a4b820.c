// cpuset_which_a4b820 @ ffffffff80a4b820  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (strong) | source: sys/freebsd/sys/kern/kern_cpuset.c */

int cpuset_which_a4b820(undefined4 param_1,ulong param_2,long *param_3,long *param_4,long *param_5)

{
  int *piVar1;
  long *plVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  int iVar6;
  long *in_GS_OFFSET;
  
  *param_3 = 0;
  *param_4 = 0;
  *param_5 = 0;
  iVar6 = 0;
  switch(param_1) {
  case 1:
    if (param_2 == 0xffffffffffffffff) {
      lVar4 = *in_GS_OFFSET;
      mtx_lock_flags(*(long *)(lVar4 + 8) + 0x148,0,0,0);
      lVar5 = *(long *)(lVar4 + 8);
    }
    else {
      lVar4 = tdfind(param_2 & 0xffffffff,0xffffffff);
      if (lVar4 == 0) {
        return 3;
      }
      lVar5 = *(long *)(lVar4 + 8);
    }
    break;
  case 2:
    if (param_2 == 0xffffffffffffffff) {
      lVar5 = *in_GS_OFFSET;
      lVar4 = 0;
      mtx_lock_flags(*(long *)(lVar5 + 8) + 0x148,0,0,0);
      lVar5 = *(long *)(lVar5 + 8);
    }
    else {
      lVar5 = pfind(param_2 & 0xffffffff);
      if (lVar5 == 0) {
        return 3;
      }
      lVar4 = 0;
    }
    break;
  case 3:
    if (param_2 == 0xffffffffffffffff) {
      plVar2 = (long *)*in_GS_OFFSET;
      thread_lock_flags_(plVar2,0,"W:/Build/J04018345/sys/freebsd/sys/kern/kern_cpuset.c",0x1c9);
      lVar5 = plVar2[0xc];
      if (*(int *)(lVar5 + 0x10) == -1) {
        lVar5 = *(long *)(lVar5 + 0x18);
      }
      LOCK();
      *(int *)(lVar5 + 8) = *(int *)(lVar5 + 8) + 1;
      UNLOCK();
      spinlock_exit(*plVar2 + 0x18,0,0,0);
    }
    else {
      lVar5 = FUN_ffffffff80a4ba70(param_2 & 0xffffffff,*in_GS_OFFSET);
    }
    if (lVar5 == 0) {
      return 3;
    }
    *param_5 = lVar5;
    return 0;
  case 4:
  case 6:
    goto switchD_ffffffff80a4b85e_caseD_4;
  case 5:
    sx_slock(&DAT_ffffffff83fd6b70,0,0,0);
    lVar5 = maybe_prison_find_child
                      (*(undefined8 *)(*(long *)(*in_GS_OFFSET + 0x140) + 0x30),param_2 & 0xffffffff
                      );
    sx_sunlock(&DAT_ffffffff83fd6b70,0,0);
    if (lVar5 == 0) {
      return 3;
    }
    LOCK();
    piVar1 = (int *)(*(long *)(lVar5 + 0xa0) + 8);
    *piVar1 = *piVar1 + 1;
    UNLOCK();
    *param_5 = *(long *)(lVar5 + 0xa0);
    mtx_unlock_flags(lVar5 + 0x58,0,0,0);
    return 0;
  default:
    iVar6 = 0x16;
    goto switchD_ffffffff80a4b85e_caseD_4;
  }
  iVar3 = p_cansched(*in_GS_OFFSET,lVar5);
  if (iVar3 == 0) {
    if (lVar4 == 0) {
      lVar4 = *(long *)(lVar5 + 0x10);
    }
    *param_3 = lVar5;
    *param_4 = lVar4;
  }
  else {
    mtx_unlock_flags(lVar5 + 0x148,0,0,0);
    iVar6 = iVar3;
  }
switchD_ffffffff80a4b85e_caseD_4:
  return iVar6;
}

