// domain_set_ccae00 @ ffffffff80ccae00  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (weak) | other evidence: vm_domain_policy_copy (FreeBSD weak:
   11.0:vm_domain_policy_copy[calls:1]) */

void domain_set_ccae00(int *param_1,uint *param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  do {
    uVar1 = *param_2;
    while ((uVar1 & 1) != 0) {
      uVar1 = *param_2;
    }
    uVar2 = param_2[1];
    uVar3 = param_2[2];
  } while (*param_2 != uVar1);
  *param_1 = *param_1 + 1;
  param_1[2] = uVar3;
  param_1[1] = uVar2;
  *param_1 = *param_1 + 1;
  return;
}

