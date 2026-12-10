// ipmicmd_80e2e310 @ ffffffff80e2e310  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmicmd_80e2e310(long param_1,uint param_2,ushort *param_3,undefined4 *param_4)

{
  code *pcVar1;
  ushort uVar2;
  int iVar3;
  long lVar4;
  ulong uVar5;
  undefined8 uVar6;
  uint uVar7;
  long local_60;
  undefined8 local_58;
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  bzero(&local_58,0x20);
  if ((*(int *)param_3 != -1) &&
     (lVar4 = id_rlock(DAT_ffffffff8277e210,*(int *)param_3,0x8001,&local_60), lVar4 != 0)) {
    FUN_ffffffff80b67ac0(&local_58,*(undefined8 *)(local_60 + 8),0x20);
    id_unlock(local_60);
  }
  switch(param_2) {
  case 0x1f00:
    uVar2 = *param_3;
    uVar5 = (ulong)*(uint *)(param_3 + 8);
    uVar6 = *(undefined8 *)(param_3 + 4);
    goto LAB_ffffffff80e2e42f;
  case 0x1f01:
  case 0x1f03:
  case 0x1f05:
    uVar2 = *param_3;
    uVar5 = (ulong)*(uint *)(param_3 + 4);
    uVar7 = 0;
    uVar6 = 0;
    break;
  case 0x1f02:
    FUN_ffffffff80b93f60(&local_58,param_3 + 4,0x19);
    uVar5 = (ulong)*(uint *)(param_3 + 0x12);
    uVar7 = 0;
    uVar2 = 0xffff;
    uVar6 = 0;
    break;
  case 0x1f04:
    uVar2 = *param_3;
    uVar5 = (ulong)*(uint *)(param_3 + 4);
    uVar7 = *(uint *)(param_3 + 0xc);
    uVar6 = *(undefined8 *)(param_3 + 8);
    break;
  default:
    printf("[IPMIMGR](%d):ERROR: ",0xb2c);
    printf("syscallPutTraceData, unexpected type=0x%08X\n",param_2);
    uVar6 = 0xffffffffffffffff;
    uVar2 = 0xffff;
    uVar5 = 0;
LAB_ffffffff80e2e42f:
    uVar7 = 0;
  }
  FUN_ffffffff80e2b650
            (param_2 & 0xffff,*(undefined4 *)(param_1 + 0x9c),
             *(undefined4 *)(*(long *)(param_1 + 8) + 0xbc),(ulong)uVar2,0xffff,0xffff,uVar5,uVar7,
             uVar6,&local_58,*(long *)(param_1 + 8) + 0x5e4,param_1 + 0x294);
  iVar3 = FUN_ffffffff80d2f940();
  pcVar1 = DAT_ffffffff83e369a0;
  if ((iVar3 != 0) && (DAT_ffffffff82ef1010 != 0)) {
    if (1 < ((ulong)((long)&LAB_ffffffff80471e28 + -(long)DAT_ffffffff83e369a0) >> 3 |
            -(long)DAT_ffffffff83e369a0 << 0x3d)) {
      FUN_ffffffff80658740(&DAT_ffffffff82e3bb40,DAT_ffffffff83e369a0);
    }
    (*pcVar1)(8,2,param_2 & 0xffff,local_58,local_50,local_48,local_40,(ulong)uVar2 | 0xffffffff0000
              ,uVar5 | (ulong)uVar7 << 0x20,uVar6);
  }
  *param_4 = 0;
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return 0;
}

