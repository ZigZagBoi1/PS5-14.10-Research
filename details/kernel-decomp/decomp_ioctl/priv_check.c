// priv_check @ ffffffff80d079b0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (strong) */

void priv_check(long param_1)

{
  maybe_priv_check_cred(*(undefined8 *)(param_1 + 0x140));
  return;
}

