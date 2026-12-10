// hook_d2f940 @ ffffffff80d2f940  (PS5 kernel 14.22, Ghidra decompilation)


bool hook_d2f940(void)

{
  return DAT_ffffffff81b1be0c == 3 || DAT_ffffffff81b1be0c == 4;
}

