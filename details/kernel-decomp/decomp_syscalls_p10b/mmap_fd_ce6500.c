// mmap_fd_ce6500 @ ffffffff80ce6500  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
mmap_fd_ce6500(long param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
              undefined2 param_5,undefined2 param_6)

{
  code *UNRECOVERED_JUMPTABLE;
  undefined8 uVar1;
  
  UNRECOVERED_JUMPTABLE = *(code **)(*(long *)(param_1 + 8) + 0x68);
  if (UNRECOVERED_JUMPTABLE == (code *)0x0) {
    return 0x13;
  }
  if (5 < ((ulong)((long)&LAB_ffffffff804770b8 + -(long)UNRECOVERED_JUMPTABLE) >> 3 |
          -(long)UNRECOVERED_JUMPTABLE << 0x3d)) {
    acl_free(&DAT_ffffffff82ac97c0,UNRECOVERED_JUMPTABLE);
  }
                    /* WARNING: Could not recover jumptable at 0xffffffff80ce6529. Too many branches
                        */
                    /* WARNING: Treating indirect jump as call */
  uVar1 = (*UNRECOVERED_JUMPTABLE)(param_1,param_2,param_3,param_4,param_5,param_6);
  return uVar1;
}

