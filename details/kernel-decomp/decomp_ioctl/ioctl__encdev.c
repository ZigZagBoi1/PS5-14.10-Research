// ioctl__encdev @ ffffffff808b6690  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__encdev(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  ushort uVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  undefined8 *in_GS_OFFSET;
  undefined1 local_170 [128];
  undefined1 local_f0 [128];
  undefined1 local_70 [16];
  undefined1 local_60 [32];
  undefined2 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  bzero(local_170,0x138);
  uVar5 = 0xfffffffd;
  if (param_2 != 0xc0284501) goto LAB_ffffffff808b6856;
  iVar4 = -0x7ff0fbff;
  if ((param_3 == (undefined8 *)0x0) || (param_5 == 0)) goto LAB_ffffffff808b6850;
  uVar2 = *(ushort *)(param_3 + 4) & 0xfffc;
  if (uVar2 == 8) {
LAB_ffffffff808b6733:
    iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
LAB_ffffffff808b673f:
    if (iVar3 != 0) {
LAB_ffffffff808b6747:
      bzero(local_170,0x138);
      uVar5 = param_3[1];
      copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
      iVar4 = copyin(uVar5,local_f0,0x80);
      if (iVar4 == 0) {
        uVar5 = param_3[2];
        copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
        iVar4 = copyin(uVar5,local_70,0x10);
        if (iVar4 == 0) {
          uVar5 = param_3[3];
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          iVar4 = copyin(uVar5,local_60,0x20);
          if (iVar4 == 0) {
            local_40 = *(undefined2 *)(param_3 + 4);
            iVar4 = FUN_ffffffff808b6410(local_170,local_f0,local_40,local_70,local_60);
            if (iVar4 == 0) {
              uVar5 = *param_3;
              copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
              iVar4 = copyout(local_170,uVar5,0x80);
            }
          }
        }
      }
    }
  }
  else {
    if (uVar2 == 4) {
      iVar3 = FUN_ffffffff808118e0(*(undefined8 *)(param_5 + 0x140));
      if (iVar3 == 0) {
        iVar3 = FUN_ffffffff80811de0(*(undefined8 *)(param_5 + 0x140));
        goto LAB_ffffffff808b673f;
      }
      goto LAB_ffffffff808b6747;
    }
    if (*(ushort *)(param_3 + 4) == 0xd) goto LAB_ffffffff808b6733;
    if (0x3b < uVar2) {
      if (uVar2 == 0x3c) {
        iVar3 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
      }
      else {
        if (uVar2 == 0x40) goto LAB_ffffffff808b6733;
        if (uVar2 != 0x5c) goto LAB_ffffffff808b6850;
        iVar3 = FUN_ffffffff80811a90(*(undefined8 *)(param_5 + 0x140));
      }
      goto LAB_ffffffff808b673f;
    }
    if (uVar2 == 0x10) goto LAB_ffffffff808b6733;
    if (uVar2 == 0x18) {
      iVar3 = FUN_ffffffff80811f40(*(undefined8 *)(param_5 + 0x140));
      goto LAB_ffffffff808b673f;
    }
  }
LAB_ffffffff808b6850:
  uVar5 = 0;
  *(int *)((long)param_3 + 0x24) = iVar4;
LAB_ffffffff808b6856:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar5;
}

