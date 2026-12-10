// ipmi_event_alloc @ ffffffff80d917c0  (PS5 kernel 14.22, Ghidra decompilation)


void ipmi_event_alloc(void)

{
  int iVar1;
  long lVar2;
  
  lVar2 = uma_zalloc(DAT_ffffffff83f66188,0,2);
  LOCK();
  UNLOCK();
  iVar1 = DAT_ffffffff83f66190 + 1;
  *(int *)(lVar2 + 0x14) = DAT_ffffffff83f66190;
  DAT_ffffffff83f66190 = iVar1;
  return;
}

