// domain_get_ccadc0 @ ffffffff80ccadc0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (weak) | other evidence: vm_domain_policy_localcopy (FreeBSD weak:
   11.0:vm_domain_policy_localcopy[calls:1]) */

void domain_get_ccadc0(undefined8 *param_1,uint *param_2)

{
  uint uVar1;
  
  do {
    uVar1 = *param_2;
    while ((uVar1 & 1) != 0) {
      uVar1 = *param_2;
    }
    *(uint *)(param_1 + 1) = param_2[2];
    *param_1 = *(undefined8 *)param_2;
  } while (*param_2 != uVar1);
  return;
}

