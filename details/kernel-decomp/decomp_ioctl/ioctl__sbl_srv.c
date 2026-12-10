// ioctl__sbl_srv @ ffffffff807ad240  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: sbl_srv_ioctl (cdevsw) */

undefined8
ioctl__sbl_srv(undefined8 param_1,long param_2,undefined8 param_3,undefined8 param_4,
              undefined8 param_5)

{
  int iVar1;
  undefined8 uVar2;
  
  uVar2 = 0xfffffffd;
  if (param_2 == 0xc0245001) {
    iVar1 = FUN_ffffffff80540090(0xc0245001,param_3,param_5);
    if (iVar1 != 0) {
      printf("ERROR: %s(%d) _sceSblKdfIoctl ret=0x%08x\n","sbl_srv_ioctl",0x7c,iVar1);
    }
    uVar2 = 0;
  }
  return uVar2;
}

