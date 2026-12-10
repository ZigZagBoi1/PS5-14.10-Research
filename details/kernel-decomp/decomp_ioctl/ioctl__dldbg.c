// ioctl__dldbg @ ffffffff80700a40  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg */

undefined8
ioctl__dldbg(undefined8 param_1,long param_2,int *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  long *in_GS_OFFSET;
  
  uVar3 = 3;
  if (99999 < *param_3) {
    return 3;
  }
  lVar2 = pfind();
  if (lVar2 == 0) {
    return 3;
  }
  if ((((*in_GS_OFFSET != 0) &&
       (iVar1 = FUN_ffffffff80811730(*(undefined8 *)(param_5 + 0x140)), iVar1 != 0)) ||
      (iVar1 = FUN_ffffffff80811f80(*(undefined8 *)(lVar2 + 0x40)), iVar1 != 0)) &&
     ((*(byte *)(lVar2 + 0xb1) & 0x20) == 0)) {
    if (param_2 == 0xc0084403) {
      uVar3 = 0;
      param_3[1] = *(int *)(lVar2 + 0xc78);
    }
    else if (param_2 == 0x80084402) {
      *(undefined4 *)(lVar2 + 0xc78) = 0;
      uVar3 = 0;
    }
    else if (param_2 == 0x80084401) {
      *(undefined4 *)(lVar2 + 0xc78) = 1;
      uVar3 = 0;
    }
    else {
      printf("%s: cmd 0x%lx is bad\n","dldbg_ioctl",param_2);
      uVar3 = 0x19;
    }
  }
  mtx_unlock_flags(lVar2 + 0x148,0,0,0);
  return uVar3;
}

