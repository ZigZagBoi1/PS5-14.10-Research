// mode_cf4720 @ ffffffff80cf4720  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (weak) | other evidence: nvme_ctrlr_cmd_identify_controller (FreeBSD
   weak: 11.0:nvme_ctrlr_cmd_identify_controller[calls:1]) */

bool mode_cf4720(uint param_1)

{
  int iVar1;
  bool bVar2;
  
  iVar1 = FUN_ffffffff80cf4570();
  if (iVar1 == 0) {
    bVar2 = false;
  }
  else {
    bVar2 = (*(byte *)((long)&DAT_ffffffff83f017f0 + (ulong)((param_1 & 0xffff) >> 3)) >>
             (param_1 & 7) & 1) == 0;
  }
  return bVar2;
}

