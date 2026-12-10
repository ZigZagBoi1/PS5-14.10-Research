// mtx_lock_flags @ ffffffff806cf8d0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: manual | other evidence: __mtx_lock_sleep (B:func-arg), __mtx_lock_sleep (FreeBSD
   strong: 11.0:__mtx_lock_sleep[calls:76], 10.0:__mtx_lock_sleep[calls:59],
   9.0:_mtx_unlock_sleep[calls:6]) */

void mtx_lock_flags(ulong *param_1)

{
  ulong *puVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  code *pcVar5;
  undefined *puVar6;
  short sVar7;
  long lVar8;
  undefined8 uVar9;
  long lVar10;
  long lVar11;
  uint uVar12;
  ulong uVar13;
  uint uVar14;
  ulong *puVar15;
  ulong *in_GS_OFFSET;
  long local_60;
  uint local_4c;
  undefined *local_48;
  undefined8 local_40;
  long local_38;
  undefined8 uStack_30;
  
  uVar4 = *in_GS_OFFSET;
  if (*(short *)(uVar4 + 0x114) != 0) {
    return;
  }
  if (*(int *)(uVar4 + 0x138) != 0) {
    uStack_30 = 0xffffffff806cf941;
    maybe___rw_wunlock_hard();
    uStack_30 = 0xffffffff806cf94d;
    FUN_ffffffff80a00f10(0xffffffff806cf93c);
    uStack_30 = 0xffffffff806cf960;
    maybe_panic(0xb,"mtx_lock in interrupt context");
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  *(short *)(uVar4 + 0x10a) = *(short *)(uVar4 + 0x10a) + 1;
  if (*param_1 == 4) {
    LOCK();
    uVar2 = *param_1;
    if (uVar2 == 4) {
      *param_1 = uVar4;
    }
    puVar6 = PTR_sdt_probe_stub_ffffffff81cdc3e8;
    UNLOCK();
    if (uVar2 == 4) {
      if (DAT_ffffffff81d0b2a8 == 0) {
        return;
      }
      if (1 < ((ulong)((long)&LAB_ffffffff80470288 + -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8) >>
               3 | -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8 << 0x3d)) {
        uStack_30 = 0xffffffff806cf9b6;
        acl_free(&DAT_ffffffff81d0a4f0,PTR_sdt_probe_stub_ffffffff81cdc3e8);
      }
      (*(code *)puVar6)(DAT_ffffffff81d0b2a8,param_1 + -3,0,0,0,0);
      return;
    }
  }
  local_38 = __stack_chk_guard;
  uVar2 = *in_GS_OFFSET;
  if (*(short *)(uVar2 + 0x114) == 0) {
    local_48 = &DAT_ffffffff81d0a5b0;
    local_40 = 0;
    if ((*param_1 & 0xfffffffffffffff8) != uVar2) {
      sVar7 = *(short *)(uVar2 + 0x10a) + -1;
      *(short *)(uVar2 + 0x10a) = sVar7;
      if (-1 < sVar7) {
        puVar1 = param_1 + -3;
        if (((*(byte *)(uVar2 + 0x108) & 4) != 0) &&
           ((int)*(short *)(uVar2 + 0x10e) + (int)*(short *)(uVar2 + 0x10c) + (int)sVar7 == 0)) {
          FUN_ffffffff808c3030(uVar2);
        }
        lVar8 = lockstat_nsecs(puVar1);
        uVar12 = 0;
        local_60 = 0;
        local_4c = 0;
LAB_ffffffff806cfaa8:
        puVar15 = param_1 + -3;
        if (*param_1 == 4) {
          *(short *)(uVar2 + 0x10a) = *(short *)(uVar2 + 0x10a) + 1;
          LOCK();
          uVar13 = *param_1;
          if (uVar13 == 4) {
            *param_1 = uVar4;
          }
          UNLOCK();
          if (uVar13 == 4) {
            lVar10 = lockstat_nsecs(puVar15);
            puVar6 = PTR_sdt_probe_stub_ffffffff81cdc3e8;
            if (DAT_ffffffff81d0b2a8 != 0) {
              if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                              -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8) >> 3 |
                      -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8 << 0x3d)) {
                acl_free(&DAT_ffffffff81d0a5c0,PTR_sdt_probe_stub_ffffffff81cdc3e8);
              }
              (*(code *)puVar6)(DAT_ffffffff81d0b2a8,puVar1,0,0,0,0);
            }
            puVar6 = PTR_sdt_probe_stub_ffffffff81cdc3e8;
            if (local_60 != 0 && DAT_ffffffff81d0b3c8 != 0) {
              if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                              -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8) >> 3 |
                      -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8 << 0x3d)) {
                acl_free(&DAT_ffffffff81d0a5e0,PTR_sdt_probe_stub_ffffffff81cdc3e8);
              }
              (*(code *)puVar6)(DAT_ffffffff81d0b3c8,puVar1,local_60,0,0,0);
            }
            puVar6 = PTR_sdt_probe_stub_ffffffff81cdc3e8;
            if (local_4c < local_40._4_4_ && DAT_ffffffff81d0b368 != 0) {
              if (1 < ((ulong)((long)&LAB_ffffffff80470288 +
                              -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8) >> 3 |
                      -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8 << 0x3d)) {
                acl_free(&DAT_ffffffff81d0a600,PTR_sdt_probe_stub_ffffffff81cdc3e8);
              }
              (*(code *)puVar6)(DAT_ffffffff81d0b368,puVar1,lVar10 - (local_60 + lVar8),0,0,0);
            }
            goto LAB_ffffffff806cfcbe;
          }
          sVar7 = *(short *)(uVar2 + 0x10a) + -1;
          *(short *)(uVar2 + 0x10a) = sVar7;
          if (sVar7 < 0) goto LAB_ffffffff806cfcda;
          if (((*(byte *)(uVar2 + 0x108) & 4) != 0) &&
             ((int)*(short *)(uVar2 + 0x10e) + (int)*(short *)(uVar2 + 0x10c) + (int)sVar7 == 0)) {
            FUN_ffffffff808c3030(uVar2);
          }
        }
        local_40 = CONCAT44(local_40._4_4_ + 1,(undefined4)local_40);
        if (uVar12 < 10 && *param_1 != 4) {
          uVar13 = *param_1 & 0xfffffffffffffff8;
          uVar12 = uVar12 + 1;
          if (*(int *)(uVar13 + 0x400) != 4) goto LAB_ffffffff806cfbb0;
          if ((*param_1 & 0xfffffffffffffff8) == uVar13) {
            uVar14 = 0;
            do {
              if ((*(int *)(uVar13 + 0x400) != 4) || (3999 < uVar14)) break;
              FUN_ffffffff80c41730(&local_48);
              uVar14 = uVar14 + 1;
            } while ((*param_1 & 0xfffffffffffffff8) == uVar13);
          }
        }
        else {
LAB_ffffffff806cfbb0:
          uVar9 = turnstile_trywait(puVar15);
          uVar13 = *param_1;
          if ((uVar13 == 4) || (*(int *)((uVar13 & 0xfffffffffffffff8) + 0x400) == 4 && uVar12 < 10)
             ) {
LAB_ffffffff806cfaa0:
            turnstile_cancel(uVar9);
          }
          else {
            if ((uVar13 & 2) == 0) {
              LOCK();
              uVar3 = *param_1;
              if (uVar13 == uVar3) {
                *param_1 = uVar13 | 2;
              }
              UNLOCK();
              if (uVar13 != uVar3) goto LAB_ffffffff806cfaa0;
            }
            lVar10 = lockstat_nsecs(puVar15);
            turnstile_wait(uVar9,*param_1 & 0xfffffffffffffff8,0);
            lVar11 = lockstat_nsecs(param_1 + -3);
            local_4c = local_4c + 1;
            local_60 = lVar11 + (local_60 - lVar10);
          }
        }
        goto LAB_ffffffff806cfaa8;
      }
      maybe___rw_wunlock_hard();
      maybe__rm_wunlock(0xffffffff806cfd1f,"__mtx_lock_sleep",(long)*(short *)(uVar2 + 0x10a));
      sVar7 = *(short *)(uVar2 + 0x10a);
      uVar9 = 0x1f;
      goto LAB_ffffffff806cfd13;
    }
    *(int *)((long)param_1 + -0xc) = *(int *)((long)param_1 + -0xc) + 1;
    LOCK();
    *param_1 = *param_1 | 1;
    UNLOCK();
  }
LAB_ffffffff806cfcbe:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  return;
LAB_ffffffff806cfcda:
  maybe___rw_wunlock_hard();
  maybe__rm_wunlock(0xffffffff806cfcda,"__mtx_lock_sleep",(long)*(short *)(uVar2 + 0x10a));
  sVar7 = *(short *)(uVar2 + 0x10a);
  uVar9 = 0x23;
LAB_ffffffff806cfd13:
  maybe_panic(uVar9,"%s: td_locks %d\n","__mtx_lock_sleep",(int)sVar7);
                    /* WARNING: Does not return */
  pcVar5 = (code *)invalidInstructionException();
  (*pcVar5)();
}

