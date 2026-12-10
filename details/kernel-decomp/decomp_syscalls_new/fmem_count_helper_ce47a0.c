// fmem_count_helper_ce47a0 @ ffffffff80ce47a0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 fmem_count_helper_ce47a0(long param_1,int param_2,void *param_3)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  ulong uVar7;
  code *pcVar8;
  int iVar9;
  undefined4 extraout_var;
  undefined4 extraout_var_00;
  long lVar10;
  long lVar11;
  long lVar12;
  long *plVar13;
  undefined8 uVar14;
  ulong uVar15;
  long *in_GS_OFFSET;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if ((param_2 == 0) || (param_2 == *(int *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc))) {
    lVar11 = *(long *)(*in_GS_OFFSET + 8);
    mtx_lock_flags(lVar11 + 0x148,0,0,0);
  }
  else {
    iVar9 = maybe_pn_fileno(*(undefined8 *)(param_1 + 0x140));
    if (iVar9 == 0) {
      uVar14 = 1;
      goto LAB_ffffffff80ce4ab5;
    }
    lVar11 = pfind(param_2);
    if (lVar11 == 0) {
      uVar14 = 3;
      goto LAB_ffffffff80ce4ab5;
    }
  }
  if ((*(uint *)(lVar11 + 0xb0) & 0x2000) == 0) {
    *(int *)(lVar11 + 0x358) = *(int *)(lVar11 + 0x358) + 1;
    if ((*(uint *)(lVar11 + 0xb0) & 0x10000000) == 0) {
      faultin(lVar11);
    }
    lVar1 = lVar11 + 0x148;
    mtx_unlock_flags(lVar1,0,0,0);
    lVar2 = *(long *)(lVar11 + 0x200);
    maybe__vm_map_lock_read(lVar2,0,0);
    uVar15 = rdtsc();
    bzero(param_3,0xb0);
    local_40 = *(long *)(lVar2 + 8);
    if (local_40 != lVar2) {
      uVar15 = CONCAT44(extraout_var,(int)uVar15) | uVar15 & 0xffffffff00000000;
      do {
        lVar3 = *(long *)(local_40 + 0x20);
        uVar7 = rdtsc();
        if ((uVar7 & 0xffffffff00000000 | CONCAT44((int)((ulong)local_40 >> 0x20),(int)uVar7)) -
            uVar15 < 0x27101) {
LAB_ffffffff80ce4940:
          if (((*(byte *)(local_40 + 0x60) & 2) == 0) &&
             (((lVar4 = *(long *)(local_40 + 0x50), lVar4 != 0 && (*(byte *)(lVar4 + 0x9d) < 9)) &&
              ((0x187U >> (*(byte *)(lVar4 + 0x9d) & 0x1f) & 1) != 0)))) {
            __rw_rlock(lVar4 + 0x18,0,0);
            lVar12 = (long)*(char *)(local_40 + 0x14c) * 0x10;
            plVar13 = (long *)((long)param_3 + lVar12 + 8);
            *plVar13 = *plVar13 + ((ulong)(*(long *)(local_40 + 0x28) - lVar3) >> 0xe);
            lVar5 = *(long *)(local_40 + 0x58);
            lVar6 = *(long *)(local_40 + 0x28);
            lVar10 = vm_page_find_least(lVar4);
            if (lVar10 != 0) {
              plVar13 = (long *)(lVar12 + (long)param_3);
              do {
                if ((ulong)((lVar5 - lVar3) + lVar6 >> 0xe) <= *(ulong *)(lVar10 + 0x28)) break;
                *plVar13 = *plVar13 + 1;
                lVar10 = *(long *)(lVar10 + 0x10);
              } while (lVar10 != 0);
            }
            _rw_runlock_cookie(lVar4 + 0x18,0,0);
          }
        }
        else {
          iVar9 = *(int *)(lVar2 + 0x1c0);
          maybe__vm_map_unlock_read(lVar2,0,0);
          pause_sbt("getres",DAT_ffffffff83b603d0,0,0x100);
          maybe__vm_map_lock_read(lVar2,0,0);
          uVar15 = rdtsc();
          uVar15 = uVar15 & 0xffffffff00000000 | CONCAT44(extraout_var_00,(int)uVar15);
          if ((*(int *)(lVar2 + 0x1c0) == iVar9) ||
             (iVar9 = maybe__vm_map_clip_start(lVar2,lVar3,&local_40), iVar9 != 0))
          goto LAB_ffffffff80ce4940;
        }
        local_40 = *(long *)(local_40 + 8);
      } while (local_40 != lVar2);
    }
    uVar14 = 0;
    maybe__vm_map_unlock_read(lVar2,0,0);
    mtx_lock_flags(lVar1,0,0,0);
    iVar9 = *(int *)(lVar11 + 0x358) + -1;
    *(int *)(lVar11 + 0x358) = iVar9;
    if ((*(byte *)(lVar11 + 0xb1) >> 5 & iVar9 == 0) != 0) {
      wakeup(lVar11 + 0x358);
    }
    mtx_unlock_flags(lVar1,0,0,0);
  }
  else {
    mtx_unlock_flags(lVar11 + 0x148,0,0,0);
    uVar14 = 3;
  }
LAB_ffffffff80ce4ab5:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar8 = (code *)invalidInstructionException();
    (*pcVar8)();
  }
  return uVar14;
}

