// ioctl__envelope @ ffffffff80e64ce0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__envelope(undefined8 param_1,long param_2,undefined4 *param_3)

{
  undefined8 uVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  void *__s;
  long lVar6;
  undefined8 *in_GS_OFFSET;
  
  uVar5 = 0xfffffffd;
  if (param_2 == 0xc3483101) {
    iVar4 = -0x7ff0f0ea;
    if (0xfffffffffffc01cf < *(long *)(param_3 + 0xca) - 0x40001U) {
      __s = malloc(0x40000);
      uVar5 = *(undefined8 *)(param_3 + 0xca);
      uVar1 = *(undefined8 *)(param_3 + 0xcc);
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar3 = copyin(uVar1,__s,uVar5);
      iVar4 = -0x7ff0f0f2;
      if (iVar3 == 0) {
        lVar6 = 0;
        if (*(long *)(param_3 + 0xce) != 0) {
          lVar6 = (long)__s + 0x1d0;
        }
        iVar4 = FUN_ffffffff80e64460
                          (*param_3,param_3 + 1,param_3[0xc1],param_3 + 0xc2,__s,
                           *(undefined8 *)(param_3 + 0xca),lVar6);
        if (iVar4 == 0) {
          lVar6 = *(long *)(param_3 + 0xce);
          if (lVar6 == 0) {
            iVar4 = 0;
          }
          else {
            lVar2 = *(long *)(param_3 + 0xca);
            copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
            iVar3 = copyout((long)__s + 0x1d0,lVar6,lVar2 + -0x1d0);
            iVar4 = -0x7ff0f0f2;
            if (iVar3 == 0) {
              iVar4 = 0;
            }
          }
        }
      }
      bzero(__s,0x40000);
      free(__s);
    }
    uVar5 = 0;
    param_3[0xd0] = iVar4;
  }
  return uVar5;
}

