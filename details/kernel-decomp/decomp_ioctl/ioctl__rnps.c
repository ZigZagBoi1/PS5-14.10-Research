// ioctl__rnps @ ffffffff80a8d3f0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: rnps_ioctl (cdevsw) */

undefined8
ioctl__rnps(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  uint uVar2;
  
  if (param_2 != 0xc0105203) {
    return 0xfffffffd;
  }
  iVar1 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar1 == 0) {
    return 1;
  }
  uVar2 = func_0xffffffff8049bc00(*param_3,*(undefined4 *)(param_3 + 1));
  if (uVar2 < 0xffffff01) {
    if (uVar2 == 0) {
      uVar2 = 0;
      goto LAB_ffffffff80a8d481;
    }
    printf("INFO1: %s(%d) Not converted error:%d\n","convertError",0x39,uVar2);
  }
  else {
    uVar2 = 0x800f1200 - uVar2;
  }
  printf("ERROR: %s(%d) verifyDecryptRnpsBundle %08x\n","rnps_ioctl",0x68,uVar2);
LAB_ffffffff80a8d481:
  *(uint *)((long)param_3 + 0xc) = uVar2;
  return 0;
}

