// ioctl__ffs_susp @ ffffffff805fedc0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | source: sys/freebsd/sys/ufs/ffs/ffs_suspend.c */

ulong ioctl__ffs_susp(undefined8 param_1,long param_2,undefined8 param_3,undefined8 param_4,
                     long param_5)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  long lVar6;
  long *in_GS_OFFSET;
  long local_60;
  undefined **local_58;
  long local_50;
  undefined4 local_48;
  undefined8 local_40;
  long local_38;
  long local_30;
  
  local_30 = __stack_chk_guard;
  iVar3 = jailed(*(undefined8 *)(param_5 + 0x140));
  uVar5 = 1;
  if (iVar3 != 0) goto LAB_ffffffff805fef89;
  sx_xlock(&DAT_ffffffff83734988,0,0,0);
  if (param_2 == 0x20005502) {
    uVar5 = FUN_ffffffff806a4c60(&local_60);
    if ((int)uVar5 == 0) {
      sx_xunlock(&DAT_ffffffff83734988,0,0);
      FUN_ffffffff806a4ec0();
      uVar5 = 0;
      goto LAB_ffffffff805fef89;
    }
  }
  else {
    uVar5 = 6;
    if (param_2 == 0x80085501) {
      lVar6 = FUN_ffffffff80750920(param_3);
      local_60 = lVar6;
      if (lVar6 == 0) {
        uVar5 = 2;
      }
      else {
        uVar4 = vfs_busy_750750(lVar6,0);
        uVar5 = (ulong)uVar4;
        vfs_rel(lVar6);
        if (uVar4 == 0) {
          iVar3 = FUN_ffffffff8065c500(lVar6);
          if (iVar3 == 0) {
            uVar5 = 0x16;
          }
          else {
            lVar1 = *(long *)(lVar6 + 0x298);
            uVar5 = 0x10;
            if (*(int *)(lVar1 + 0x10c) == 0) {
              _vn_lock(*(undefined8 *)(lVar1 + 0x20),0x80400,
                       "W:/Build/J04018345/sys/freebsd/sys/ufs/ffs/ffs_suspend.c",0xc5);
              local_50 = *(long *)(lVar1 + 0x20);
              local_38 = *in_GS_OFFSET;
              local_40 = *(undefined8 *)(local_38 + 0x140);
              local_58 = &PTR_s_vop_access_ffffffff81d1b0f8;
              local_48 = 0x180;
              uVar4 = VOP_ACCESS_APV(*(undefined8 *)(local_50 + 8),&local_58);
              uVar5 = (ulong)uVar4;
              local_50 = *(long *)(lVar1 + 0x20);
              local_58 = &PTR_s_vop_unlock_ffffffff81d1d448;
              local_48 = 0;
              VOP_UNLOCK_APV(*(undefined8 *)(local_50 + 8),&local_58);
              if (uVar4 == 0) {
                uVar4 = vfs_write_suspend(lVar6,1);
                if (uVar4 == 0) {
                  *(undefined4 *)(lVar1 + 0x10c) = 1;
                  uVar5 = FUN_ffffffff806a4ca0(lVar6,&LAB_ffffffff804697f0);
                  goto LAB_ffffffff805fef73;
                }
                uVar5 = (ulong)uVar4;
              }
            }
          }
          vfs_unbusy(lVar6);
        }
      }
    }
  }
LAB_ffffffff805fef73:
  sx_xunlock(&DAT_ffffffff83734988,0,0);
LAB_ffffffff805fef89:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar5;
}

