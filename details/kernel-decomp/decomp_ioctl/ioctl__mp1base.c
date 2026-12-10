// ioctl__mp1base @ ffffffff80ad0ce0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

int ioctl__mp1base(undefined8 param_1,long param_2,undefined4 *param_3,undefined4 param_4,
                  long param_5)

{
  undefined4 uVar1;
  code *pcVar2;
  bool bVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  undefined8 *in_GS_OFFSET;
  int local_44;
  undefined1 local_40 [8];
  long local_38;
  
  local_38 = __stack_chk_guard;
  iVar5 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar5 == 0) {
    iVar5 = 1;
    goto LAB_ffffffff80ad1114;
  }
  iVar5 = FUN_ffffffff806a4c60(local_40);
  if (iVar5 != 0) goto LAB_ffffffff80ad1114;
  bVar4 = true;
  switch(param_2) {
  case 0x8004ae03:
    break;
  case 0x8004ae04:
    break;
  case 0x8004ae05:
    break;
  case 0x8004ae06:
    break;
  case 0x8004ae07:
    break;
  case 0x8004ae08:
    break;
  case 0x8004ae09:
    break;
  case 0x8004ae0a:
    break;
  case 0x8004ae0b:
    break;
  case 0x8004ae0c:
    break;
  case 0x8004ae0d:
    break;
  case 0x8004ae0e:
    break;
  case 0x8004ae0f:
    break;
  case 0x8004ae10:
    break;
  case 0x8004ae11:
    break;
  case 0x8004ae12:
    break;
  case 0x8004ae13:
    break;
  case 0x8004ae14:
    break;
  case 0x8004ae15:
    break;
  case 0x8004ae16:
    break;
  case 0x8004ae17:
    break;
  case 0x8004ae18:
  case 0x8004ae19:
  case 0x8004ae1a:
  case 0x8004ae1b:
  case 0x8004ae1c:
  case 0x8004ae1d:
  case 0x8004ae1e:
  case 0x8004ae1f:
  case 0x8004ae20:
    goto switchD_ffffffff80ad0d75_caseD_8004ae18;
  case 0x8004ae21:
    uVar1 = *param_3;
    iVar5 = ref_mp1_df_pstate_check_dce(uVar1);
    if (iVar5 == 0) {
      FUN_ffffffff80b8f5e0();
      iVar5 = FUN_ffffffff80a782c0(uVar1,&local_44);
      if (iVar5 == 0) {
        if (local_44 != 0) {
          printf("memp start with muted %d\n");
        }
        mtx_lock_flags(&DAT_ffffffff83d860b0,0,0,0);
        iVar5 = FUN_ffffffff80dba030(param_1,0x8004ae21,param_3,param_4,param_5);
        if ((iVar5 == 0x10) && (DAT_ffffffff83d860e0 == 0)) {
          DAT_ffffffff83d860e0 = 1;
          mtx_unlock_flags(&DAT_ffffffff83d860b0,0,0,0);
          FUN_ffffffff80a783e0();
          FUN_ffffffff80b8f6c0();
          FUN_ffffffff80ad1240();
          iVar5 = 0x10;
        }
        else {
          mtx_unlock_flags(&DAT_ffffffff83d860b0,0,0,0);
          FUN_ffffffff80a783e0();
          FUN_ffffffff80b8f6c0();
        }
      }
      else {
        printf("[MP1ERROR] : %s: memp start error (%d)\n","mp1_ioctl",iVar5);
        FUN_ffffffff80b8f6c0();
      }
    }
    else {
      printf("[MP1ERROR] : %s: memp skipped\n","mp1_ioctl");
    }
    goto LAB_ffffffff80ad1114;
  default:
    if ((param_2 == 0x806cae02) || (param_2 == 0xc004ae18)) break;
    goto switchD_ffffffff80ad0d75_caseD_8004ae18;
  }
  lVar7 = eventhandler_find_list("socclk_pre_change");
  if (lVar7 != 0) {
    iVar5 = *(int *)(lVar7 + 0xc);
    *(int *)(lVar7 + 0xc) = iVar5 + 1;
    plVar8 = *(long **)(lVar7 + 0x40);
    if (plVar8 != (long *)0x0) {
      do {
        if ((int)plVar8[2] != -1) {
          mtx_unlock_flags(lVar7 + 0x28,0,0,0);
          pcVar2 = (code *)plVar8[5];
          if (0x2f < ((ulong)((long)&LAB_ffffffff80473018 + -(long)pcVar2) >> 3 |
                     -(long)pcVar2 << 0x3d)) {
            acl_free(&DAT_ffffffff827899e0,pcVar2);
          }
          (*pcVar2)(plVar8[3]);
          mtx_lock_flags(lVar7 + 0x28,0,0);
        }
        plVar8 = (long *)*plVar8;
      } while (plVar8 != (long *)0x0);
      iVar5 = *(int *)(lVar7 + 0xc) + -1;
    }
    *(int *)(lVar7 + 0xc) = iVar5;
    if (iVar5 == 0) {
      eventhandler_prune_list(lVar7);
    }
    mtx_unlock_flags(lVar7 + 0x28,0,0,0);
  }
  bVar4 = false;
switchD_ffffffff80ad0d75_caseD_8004ae18:
  mtx_lock_flags(&DAT_ffffffff83d860b0,0,0,0);
  iVar5 = FUN_ffffffff80dba030(param_1,param_2,param_3,param_4,param_5);
  bVar3 = DAT_ffffffff83d860e0 == 0;
  if (iVar5 == 0x10 && bVar3) {
    DAT_ffffffff83d860e0 = 1;
  }
  mtx_unlock_flags(&DAT_ffffffff83d860b0,0,0,0);
  if ((!bVar4) && (lVar7 = eventhandler_find_list("socclk_post_change"), lVar7 != 0)) {
    iVar6 = *(int *)(lVar7 + 0xc);
    *(int *)(lVar7 + 0xc) = iVar6 + 1;
    plVar8 = *(long **)(lVar7 + 0x40);
    if (plVar8 != (long *)0x0) {
      do {
        if ((int)plVar8[2] != -1) {
          mtx_unlock_flags(lVar7 + 0x28,0,0,0);
          pcVar2 = (code *)plVar8[5];
          if (0x2f < ((ulong)((long)&LAB_ffffffff80473018 + -(long)pcVar2) >> 3 |
                     -(long)pcVar2 << 0x3d)) {
            acl_free(&DAT_ffffffff82789a00,pcVar2);
          }
          (*pcVar2)(plVar8[3]);
          mtx_lock_flags(lVar7 + 0x28,0,0);
        }
        plVar8 = (long *)*plVar8;
      } while (plVar8 != (long *)0x0);
      iVar6 = *(int *)(lVar7 + 0xc) + -1;
    }
    *(int *)(lVar7 + 0xc) = iVar6;
    if (iVar6 == 0) {
      eventhandler_prune_list(lVar7);
    }
    mtx_unlock_flags(lVar7 + 0x28,0,0,0);
  }
  if (iVar5 == 0x10 && bVar3) {
    printf("[MP1] %s\n","mp1_raise_exception");
    iVar6 = FUN_ffffffff80eccfe0(*in_GS_OFFSET,0xa002030d);
    iVar5 = 0x10;
    if (iVar6 != 0) {
      printf("[MP1ERROR] : %s: %d\n","mp1_raise_exception",iVar6);
    }
  }
LAB_ffffffff80ad1114:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return iVar5;
}

