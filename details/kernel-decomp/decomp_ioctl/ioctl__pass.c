// ioctl__pass @ ffffffff80d72150  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

void ioctl__pass(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined4 param_4,
                undefined8 param_5)

{
  int iVar1;
  
  iVar1 = passdoioctl();
  if (iVar1 == 0x19) {
    FUN_ffffffff80a5aa40(param_1,param_2,param_3,param_4,param_5,&LAB_ffffffff80473e88);
    return;
  }
  return;
}

