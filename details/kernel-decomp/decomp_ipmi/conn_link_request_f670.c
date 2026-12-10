// conn_link_request_f670 @ ffffffff8059f670  (PS5 kernel 14.22, Ghidra decompilation)


int conn_link_request_f670(int param_1,long param_2,undefined8 param_3)

{
  int iVar1;
  long *plVar2;
  
  plVar2 = *(long **)(DAT_ffffffff8277e218 + 0x38);
  if (plVar2 == (long *)0x0) {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    do {
      if (((int)plVar2[3] == param_1) && (*(int *)((long)plVar2 + 0x1c) == *(int *)(param_2 + 0x20))
         ) {
        printf("[IPMIMGR](%d):ERROR: ",0x482);
        printf("syscallConnectWithWaitServer(0x%08x:%s), old ConnectRequest found. flags=0x%08x, 0x%08x 0x%08x\n"
               ,param_1,param_3,*(undefined4 *)((long)plVar2 + 0x14),*(undefined4 *)(param_2 + 0x20)
               ,*(undefined4 *)((long)plVar2 + 0x1c));
        iVar1 = iVar1 + 1;
      }
      plVar2 = (long *)*plVar2;
    } while (plVar2 != (long *)0x0);
  }
  return iVar1;
}

