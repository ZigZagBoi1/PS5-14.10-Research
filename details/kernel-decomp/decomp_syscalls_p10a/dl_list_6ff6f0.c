// dl_list_6ff6f0 @ ffffffff806ff6f0  (PS5 kernel 14.22, Ghidra decompilation)


ulong dl_list_6ff6f0(long param_1,undefined8 param_2,uint param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  uint uVar2;
  long *plVar3;
  long *plVar4;
  uint *puVar5;
  ulong uVar6;
  undefined8 *in_GS_OFFSET;
  uint local_40 [2];
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (*(long *)(param_1 + 1000) == 0) {
    local_40[1] = 0;
    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
    puVar5 = local_40 + 1;
  }
  else {
    uVar6 = 0;
    sx_xlock(*(long *)(param_1 + 1000) + 0x70,0,0,0);
    plVar4 = *(long **)(param_1 + 1000);
    if (*(long *)plVar4[2] == 0) {
      sx_xunlock(plVar4 + 0xe,0,0);
      local_40[1] = 0;
      copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar6 = copyout(local_40 + 1,param_4,4);
      goto LAB_ffffffff806ff8ad;
    }
    plVar3 = (long *)*plVar4;
    if (plVar3 != (long *)0x0) {
      uVar6 = 0;
      do {
        if (uVar6 == 0x300) {
          sx_xunlock(*(long *)(param_1 + 1000) + 0x70,0,0);
          maybe___rw_wunlock_hard();
          maybe_mac_vnode_create_extattr(0xffffffff806ff8f9,0x300);
          maybe_panic(9,"Module number %d exceeds the upper bound.",0x300);
                    /* WARNING: Does not return */
          pcVar1 = (code *)invalidInstructionException();
          (*pcVar1)();
        }
        *(long *)(param_5 + uVar6 * 8) = plVar3[5];
        uVar6 = uVar6 + 1;
        plVar3 = (long *)*plVar3;
      } while (plVar3 != (long *)0x0);
      plVar4 = *(long **)(param_1 + 1000);
    }
    local_40[0] = (uint)uVar6;
    sx_xunlock(plVar4 + 0xe,0,0);
    if (param_3 < (uint)uVar6 || param_3 == 0) {
      copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
      uVar2 = copyout(local_40,param_4,4);
      uVar6 = 0xc;
      if (uVar2 != 0) {
        uVar6 = (ulong)uVar2;
      }
      goto LAB_ffffffff806ff8ad;
    }
    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
    uVar6 = copyout(param_5,param_2,(uVar6 & 0xffffffff) << 3);
    if ((int)uVar6 != 0) goto LAB_ffffffff806ff8ad;
    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
    puVar5 = local_40;
  }
  uVar6 = copyout(puVar5,param_4,4);
LAB_ffffffff806ff8ad:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar6;
}

