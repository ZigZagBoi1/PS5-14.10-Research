// ioctl__usb @ ffffffff80ed4240  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__usb(undefined8 param_1,long param_2,long *param_3,undefined4 param_4,undefined8 param_5
                )

{
  undefined1 uVar1;
  long lVar2;
  code *pcVar3;
  long lVar4;
  undefined *UNRECOVERED_JUMPTABLE;
  uint uVar5;
  uint uVar6;
  ulong uVar7;
  uint uVar8;
  undefined8 uVar9;
  int iVar10;
  long *plVar11;
  uint uVar12;
  ulong *in_GS_OFFSET;
  char local_3a;
  undefined1 local_39;
  long local_38;
  
  UNRECOVERED_JUMPTABLE = PTR_LAB_ffffffff81d184d0;
  local_38 = __stack_chk_guard;
  uVar7 = 0x19;
  if (0x8010557e < param_2) {
    if ((param_2 - 0x80405102U < 2) || (param_2 - 0xc0405100U < 2)) {
      if (1 < ((ulong)((long)&LAB_ffffffff80478748 + -(long)PTR_LAB_ffffffff81d184d0) >> 3 |
              -(long)PTR_LAB_ffffffff81d184d0 << 0x3d)) {
        acl_free(&DAT_ffffffff82e45050,PTR_LAB_ffffffff81d184d0);
      }
      if (__stack_chk_guard == local_38) {
                    /* WARNING: Could not recover jumptable at 0xffffffff80ed42e0. Too many branches
                        */
                    /* WARNING: Treating indirect jump as call */
        uVar7 = (*(code *)UNRECOVERED_JUMPTABLE)
                          (param_2,param_3,param_4,param_5,param_5,UNRECOVERED_JUMPTABLE);
        return uVar7;
      }
      goto LAB_ffffffff80ed45ec;
    }
    if (param_2 == 0x8010557f) {
      lVar2 = *param_3;
      iVar10 = (int)param_3[1];
      uVar12 = *(uint *)((long)param_3 + 0xc);
      uVar7 = 0;
      sx_xlock(&DAT_ffffffff8404d990,0,0,0);
      plVar11 = DAT_ffffffff8404d9b0;
      if (DAT_ffffffff8404d9b0 != (long *)0x0) {
        do {
          uVar8 = (uint)uVar7;
          if ((uint)*(byte *)((long)plVar11 + 0x51) + (uint)*(byte *)(plVar11 + 10) < 0xfd) {
            if (iVar10 == 0) {
              uVar5 = *(byte *)((long)plVar11 + 0x51) + 3 + (uint)*(byte *)(plVar11 + 10);
              if (uVar12 < uVar5) break;
              local_39 = (undefined1)uVar5;
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              uVar6 = copyout(&local_39,uVar7 + lVar2,1);
              if (uVar6 != 0) goto LAB_ffffffff80ed45a7;
              lVar4 = plVar11[10];
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              uVar6 = copyout(plVar11 + 2,(ulong)(uVar8 + 1) + lVar2,(char)lVar4);
              if (uVar6 != 0) goto LAB_ffffffff80ed45a7;
              local_39 = 0;
              uVar8 = uVar8 + 1 + (uint)*(byte *)(plVar11 + 10);
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              uVar6 = copyout(&local_39,(ulong)uVar8 + lVar2,1);
              if (uVar6 != 0) goto LAB_ffffffff80ed45a7;
              uVar1 = *(undefined1 *)((long)plVar11 + 0x51);
              uVar8 = uVar8 + 1;
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              uVar6 = copyout(plVar11 + 6,(ulong)uVar8 + lVar2,uVar1);
              if (uVar6 != 0) goto LAB_ffffffff80ed45a7;
              local_39 = 0;
              uVar8 = uVar8 + *(byte *)((long)plVar11 + 0x51);
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              uVar6 = copyout(&local_39,(ulong)uVar8 + lVar2,1);
              if (uVar6 != 0) goto LAB_ffffffff80ed45a7;
              uVar7 = (ulong)(uVar8 + 1);
              iVar10 = 0;
              uVar12 = uVar12 - uVar5;
            }
            else {
              iVar10 = iVar10 + -1;
            }
          }
          uVar8 = (uint)uVar7;
          plVar11 = (long *)*plVar11;
        } while (plVar11 != (long *)0x0);
        uVar7 = (ulong)uVar8;
      }
      if (uVar12 == 0) {
        uVar6 = 0;
      }
      else {
        local_39 = 0;
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        uVar6 = copyout(&local_39,uVar7 + lVar2,1);
      }
LAB_ffffffff80ed45a7:
      uVar7 = (ulong)uVar6;
      if ((DAT_ffffffff8404d9a8 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
        sx_xunlock();
      }
      else {
        sx_sunlock(&DAT_ffffffff8404d990,0,0);
      }
    }
    goto LAB_ffffffff80ed4550;
  }
  if (param_2 < 0x40045594) {
    if (param_2 == 0x200055c9) {
      uVar7 = FUN_ffffffff80600770(&local_3a);
      if (((int)uVar7 == 0) && (local_3a == '\0')) {
        uVar9 = 1;
        goto LAB_ffffffff80ed453f;
      }
    }
    else if (((param_2 == 0x200055ca) && (uVar7 = FUN_ffffffff80600770(&local_3a), (int)uVar7 == 0))
            && (local_3a != '\0')) {
      uVar9 = 0;
LAB_ffffffff80ed453f:
      FUN_ffffffff80600790(uVar9);
      goto LAB_ffffffff80ed454e;
    }
  }
  else {
    if (param_2 == 0x40045594) {
      *(undefined4 *)param_3 = DAT_ffffffff84031190;
    }
    else {
      if ((param_2 != 0x80045593) || (uVar7 = priv_check(*in_GS_OFFSET,0xe), (int)uVar7 != 0))
      goto LAB_ffffffff80ed4550;
      DAT_ffffffff84031190 = (undefined4)*param_3;
    }
LAB_ffffffff80ed454e:
    uVar7 = 0;
  }
LAB_ffffffff80ed4550:
  if (__stack_chk_guard == local_38) {
    return uVar7;
  }
LAB_ffffffff80ed45ec:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}

