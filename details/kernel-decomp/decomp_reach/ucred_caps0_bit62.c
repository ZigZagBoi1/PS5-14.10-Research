// ucred_caps0_bit62 @ ffffffff80811680  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (weak) | other evidence: pn_fileno (FreeBSD weak:
   9.0:pn_fileno[calls:1]) */

uint ucred_caps0_bit62(long param_1)

{
  return (uint)((ulong)*(undefined8 *)(param_1 + 0x60) >> 0x3e) & 1;
}

