// ip6_pcbopt @ ffffffff80841110  (PS5 kernel 14.22, Ghidra decompilation)


undefined4
ip6_pcbopt(undefined4 param_1,undefined8 param_2,undefined4 param_3,undefined8 param_4,
          undefined8 param_5,long param_6)

{
  undefined4 uVar1;
  long lVar2;
  
  lVar2 = malloc(0xd0,&M_IP6OPT,2);
  func_0xffffffff809e4af0(param_6 + 0x180,0,0);
  if (*(long *)(param_6 + 0x120) == 0) {
    *(long *)(param_6 + 0x120) = lVar2;
    bzero(lVar2,0xd0);
    *(undefined4 *)(lVar2 + 8) = 0xffffffff;
    *(undefined8 *)(lVar2 + 0xc0) = 0xffffffffffffffff;
    *(undefined4 *)(lVar2 + 200) = 0xffffffff;
  }
  else {
    free(lVar2,&M_IP6OPT);
  }
  uVar1 = ip6_setpktopt(param_1,param_2,param_3,*(undefined8 *)(param_6 + 0x120),param_4,1,0,param_5
                       );
  func_0xffffffff809e52f0(param_6 + 0x180,0,0);
  return uVar1;
}

