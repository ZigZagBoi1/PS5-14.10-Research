// copyinstr @ ffffffff80461530  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: manual | other evidence: ktrcapfail (FreeBSD weak: 11.0:ktrcapfail[calls:1]) */

undefined8
copyinstr(char *param_1,char *param_2,char *param_3,long *param_4,undefined8 param_5,
         undefined8 param_6,undefined1 param_7)

{
  char cVar1;
  undefined8 uVar2;
  char *extraout_RDX;
  char *pcVar3;
  char *pcVar4;
  char *pcVar5;
  long *in_GS_OFFSET;
  char acStack_88 [128];
  
  if (!CARRY8((ulong)param_2,(ulong)param_3)) {
    if ((param_2 + (long)param_3 <= acStack_88 + 0x80) || ((long)&param_7 <= (long)param_2))
    goto LAB_ffffffff8046155a;
    param_1 = param_2;
    FUN_ffffffff80460c00();
    param_2 = param_3;
  }
  FUN_ffffffff80460c10();
  param_3 = extraout_RDX;
LAB_ffffffff8046155a:
  *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0xffffffff804615eb;
  pcVar5 = param_3;
  if ((param_1 < (char *)0x800000000000) &&
     (pcVar3 = *(char **)(*in_GS_OFFSET + 8), pcVar3[0x591] == '\0')) {
    if (pcVar3 < param_3) {
      pcVar5 = pcVar3;
    }
    pcVar3 = pcVar5 + 1;
    pcVar4 = (char *)((ulong)param_1 & 0x7fffffffffff);
    do {
      param_3 = pcVar3;
      pcVar3 = param_3 + -1;
      if (pcVar3 == (char *)0x0) {
        param_3 = (char *)0x0;
        if ((char *)0x7fffffffffff < pcVar4) goto LAB_ffffffff804615eb;
        uVar2 = 0x3f;
        goto LAB_ffffffff804615f5;
      }
      cVar1 = *pcVar4;
      *param_2 = cVar1;
      pcVar4 = pcVar4 + 1;
      param_2 = param_2 + 1;
    } while (cVar1 != '\0');
    param_3 = param_3 + -2;
    uVar2 = 0;
  }
  else {
LAB_ffffffff804615eb:
    uVar2 = 0xe;
  }
LAB_ffffffff804615f5:
  *(undefined8 *)(in_GS_OFFSET[4] + 0x108) = 0;
  if (param_4 != (long *)0x0) {
    *param_4 = (long)pcVar5 - (long)param_3;
  }
  return uVar2;
}

