// ioctl__pltauth0__pltauth1 @ ffffffff807f9b60  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg | other evidence: pltauth0_ioctl (cdevsw), pltauth1_ioctl (cdevsw) */

undefined8
ioctl__pltauth0__pltauth1
          (undefined8 param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  uint *puVar1;
  code *pcVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  undefined4 uVar6;
  ulong uVar7;
  undefined8 uVar8;
  char *pcVar9;
  undefined8 uVar10;
  undefined8 *in_GS_OFFSET;
  long local_58 [4];
  long local_38;
  
  local_38 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff83908800,0,0,0);
  iVar3 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
  if (iVar3 == 0) {
    printf("ERROR: %s(%d) !IsShellcoreProcess\n","pltauth_ioctl_nolock",0x113);
    uVar10 = 1;
    goto LAB_ffffffff807f9ee8;
  }
  uVar10 = 0xfffffffd;
  if (param_2 < 0xc040530d) {
    if (param_2 == 0xc024530f) {
      uVar4 = FUN_ffffffff80a86150(local_58);
      if (uVar4 == 0) {
        *param_3 = 0;
        memcpy(param_3 + 1,local_58,0x20);
      }
      else {
        printf("ERROR: %s(%d) sceSblPltAuth2GetKdsMac %d\n","pltauth_ioctl_nolock",0x198,uVar4);
        uVar5 = 0x800f0005;
        if (0xffffffc9 < uVar4) {
          uVar5 = *(uint *)(&DAT_ffffffff81957840 + (long)(int)uVar4 * 4);
        }
        *param_3 = uVar5;
      }
      uVar10 = 0;
      goto LAB_ffffffff807f9ee8;
    }
    if (param_2 != 0xc040530c) goto LAB_ffffffff807f9ee8;
    uVar4 = FUN_ffffffff80a859a0(DAT_ffffffff83910000);
    if (uVar4 != 0) {
      printf("ERROR: %s(%d) sceSblPltAuth2GenC1 %d\n","pltauth_ioctl_nolock",0x11b,uVar4);
joined_r0xffffffff807f9ded:
      uVar5 = 0x800f0005;
      if (0xffffffc9 < uVar4) {
        uVar5 = *(uint *)(&DAT_ffffffff81957840 + (long)(int)uVar4 * 4);
      }
      uVar10 = 0;
      param_3[0xe] = uVar5;
      goto LAB_ffffffff807f9ee8;
    }
    param_3[0xe] = 0;
    uVar10 = *(undefined8 *)(param_3 + 6);
    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar3 = copyout(&DAT_ffffffff8390c000,uVar10,0x1d0);
joined_r0xffffffff807fa016:
    uVar10 = 0;
    if (iVar3 == 0) goto LAB_ffffffff807f9ee8;
  }
  else {
    puVar1 = param_3 + 0xf;
    if (param_2 == 0xc040530d) {
      uVar7 = (ulong)*param_3;
      if (uVar7 == 0x1e0) {
        uVar7 = (ulong)param_3[8];
        if (uVar7 == 0x1290) {
          uVar10 = *(undefined8 *)(param_3 + 2);
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          iVar3 = copyin(uVar10,&DAT_ffffffff8390c000,0x1e0);
          if (iVar3 == 0) {
            bzero(&DAT_ffffffff8390c1e0,0x1290);
            iVar3 = FUN_ffffffff807fa0f0(*(undefined8 *)(param_3 + 10));
            if (iVar3 == 0) {
              memcpy(&DAT_ffffffff83910010,&DAT_ffffffff8390c468,0x1000);
              uVar4 = FUN_ffffffff80a85b60
                                (DAT_ffffffff83910000,DAT_ffffffff83910000,
                                 DAT_ffffffff83910000 + 0x1e0,1,puVar1);
              if (uVar4 != 0) {
                printf("ERROR: %s(%d) sceSblPltAuth2VeriR1C2GenR2 %d, %04hx\n",
                       "pltauth_ioctl_nolock",0x14d,uVar4,(short)*puVar1);
                goto joined_r0xffffffff807f9ded;
              }
              param_3[0xe] = 0;
              iVar3 = FUN_ffffffff807fa0a0(&DAT_ffffffff8390c000,*(undefined8 *)(param_3 + 6),0x3c0)
              ;
              goto joined_r0xffffffff807fa016;
            }
          }
          goto LAB_ffffffff807f9e9b;
        }
        pcVar9 = "ERROR: %s(%d) in2_size %ld\n";
        uVar8 = 0x131;
      }
      else {
        pcVar9 = "ERROR: %s(%d) in_size %ld\n";
        uVar8 = 299;
      }
LAB_ffffffff807f9eda:
      uVar10 = 0;
      printf(pcVar9,"pltauth_ioctl_nolock",uVar8,uVar7);
      param_3[0xe] = 0x800f0016;
      goto LAB_ffffffff807f9ee8;
    }
    if (param_2 != 0xc040530e) goto LAB_ffffffff807f9ee8;
    uVar7 = (ulong)*param_3;
    if (*param_3 - 0x4001 < 0xffffc057) {
      pcVar9 = "ERROR: %s(%d) in_size %ld\n";
      uVar8 = 0x168;
      goto LAB_ffffffff807f9eda;
    }
    uVar8 = *(undefined8 *)(param_3 + 2);
    uVar10 = 0;
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar3 = copyin(uVar8,&DAT_ffffffff8390c000,uVar7);
    if (iVar3 != 0) {
      param_3[0xe] = 0x800f000e;
      goto LAB_ffffffff807f9ee8;
    }
    local_58[0] = 0;
    uVar6 = FUN_ffffffff8064dd10(&DAT_ffffffff83910010,0xfff);
    uVar4 = FUN_ffffffff80a85f70
                      (DAT_ffffffff83910000,uVar7,DAT_ffffffff83911010,uVar6,puVar1,local_58);
    if (uVar4 != 0) {
      printf("ERROR: %s(%d) sceSblPltAuthResult %d\n","pltauth_ioctl_nolock",0x177,uVar4);
      goto joined_r0xffffffff807f9ded;
    }
    if (local_58[0] == 0) {
      uVar10 = 0;
      printf("ERROR: %s(%d) no epoch in result\n","pltauth_ioctl_nolock",0x17d);
      param_3[0xe] = 0x800f0005;
      goto LAB_ffffffff807f9ee8;
    }
    param_3[0xe] = 0;
    iVar3 = FUN_ffffffff807fa0a0(&DAT_ffffffff8390c038,*(undefined8 *)(param_3 + 6),uVar7 - 0x58);
    if (iVar3 == 0) {
      param_3[4] = (uint)(uVar7 - 0x58);
      FUN_ffffffff807fa130(local_58[0]);
      param_3[0xe] = 0;
      goto LAB_ffffffff807f9ee8;
    }
  }
LAB_ffffffff807f9e9b:
  uVar10 = 0;
  param_3[0xe] = 0x800f000e;
LAB_ffffffff807f9ee8:
  sx_xunlock(&DAT_ffffffff83908800,0,0);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar10;
}

