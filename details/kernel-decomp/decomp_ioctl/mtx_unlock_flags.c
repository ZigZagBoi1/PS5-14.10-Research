// mtx_unlock_flags @ ffffffff806cfe70  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: manual | other evidence: __mtx_unlock_flags (B:func-arg), __mtx_unlock_sleep (FreeBSD
   strong: 11.0:__mtx_unlock_sleep[calls:65], 10.0:__mtx_unlock_sleep[calls:46],
   9.0:_mtx_lock_sleep[calls:8]) */

void mtx_unlock_flags(ulong *param_1)

{
  ulong *puVar1;
  ulong uVar2;
  ulong uVar3;
  code *pcVar4;
  undefined *puVar5;
  short sVar6;
  int iVar7;
  undefined8 uVar8;
  ulong *in_GS_OFFSET;
  
  puVar5 = PTR_sdt_probe_stub_ffffffff81cdc3e8;
  uVar3 = *in_GS_OFFSET;
  if (*(short *)(uVar3 + 0x114) != 0) {
    return;
  }
  puVar1 = param_1 + -3;
  if (*(int *)((long)param_1 + -0xc) == 0 && DAT_ffffffff81d0b308 != 0) {
    if (1 < ((ulong)((long)&LAB_ffffffff80470288 + -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8) >> 3
            | -(long)PTR_sdt_probe_stub_ffffffff81cdc3e8 << 0x3d)) {
      acl_free(&DAT_ffffffff81d0a510,PTR_sdt_probe_stub_ffffffff81cdc3e8);
    }
    (*(code *)puVar5)(DAT_ffffffff81d0b308,puVar1,0,0,0,0);
  }
  if (*param_1 == uVar3) {
    LOCK();
    uVar2 = *param_1;
    if (uVar3 == uVar2) {
      *param_1 = 4;
    }
    UNLOCK();
    if (uVar3 == uVar2) goto LAB_ffffffff806cff34;
  }
  if (*(short *)(*in_GS_OFFSET + 0x114) == 0) {
    if (*(int *)((long)param_1 + -0xc) == 0) {
      FUN_ffffffff806363b0(puVar1);
      uVar8 = FUN_ffffffff806364d0(puVar1);
      FUN_ffffffff80636b90(uVar8,0);
      *param_1 = 4;
      FUN_ffffffff80636d00(uVar8,0);
      FUN_ffffffff80636540(puVar1);
    }
    else {
      iVar7 = *(int *)((long)param_1 + -0xc) + -1;
      *(int *)((long)param_1 + -0xc) = iVar7;
      if (iVar7 == 0) {
        LOCK();
        *param_1 = *param_1 & 0xfffffffffffffffe;
        UNLOCK();
      }
    }
  }
LAB_ffffffff806cff34:
  sVar6 = *(short *)(uVar3 + 0x10a) + -1;
  *(short *)(uVar3 + 0x10a) = sVar6;
  if (sVar6 < 0) {
    maybe___rw_wunlock_hard();
    maybe__rm_wunlock(0xffffffff806cff88,"__mtx_unlock_flags",(long)*(short *)(uVar3 + 0x10a));
    sVar6 = *(short *)(uVar3 + 0x10a);
    uVar8 = 0xf;
  }
  else {
    if ((((*(byte *)(uVar3 + 0x108) & 4) == 0) ||
        ((int)*(short *)(uVar3 + 0x10e) + (int)*(short *)(uVar3 + 0x10c) + (int)sVar6 != 0)) ||
       (FUN_ffffffff808c3030(uVar3), -1 < *(short *)(uVar3 + 0x10a))) {
      return;
    }
    maybe___rw_wunlock_hard();
    maybe__rm_wunlock(0xffffffff806cffc0,"__mtx_unlock_flags",(long)*(short *)(uVar3 + 0x10a));
    sVar6 = *(short *)(uVar3 + 0x10a);
    uVar8 = 0x13;
  }
  maybe_panic(uVar8,"%s: td_locks %d\n","__mtx_unlock_flags",(int)sVar6);
                    /* WARNING: Does not return */
  pcVar4 = (code *)invalidInstructionException();
  (*pcVar4)();
}

