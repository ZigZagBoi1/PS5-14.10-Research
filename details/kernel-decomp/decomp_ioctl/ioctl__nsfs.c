// ioctl__nsfs @ ffffffff80bb5660  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__nsfs(undefined8 param_1,long param_2,long *param_3,undefined8 param_4,
                 undefined8 param_5)

{
  code *pcVar1;
  undefined2 uVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  ulong uVar6;
  long lVar7;
  long lVar8;
  undefined8 uVar9;
  char *pcVar10;
  char *pcVar11;
  undefined8 *in_GS_OFFSET;
  long local_888;
  long local_880;
  long local_878;
  long local_870;
  long local_868;
  long local_860;
  long local_858;
  char *local_850;
  char *local_848;
  char *local_840;
  undefined4 local_838 [2];
  long local_830;
  undefined4 local_828;
  char local_438 [96];
  long local_3d8;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar6 = priv_check(param_5,0x2ab);
  if ((int)uVar6 != 0) goto LAB_ffffffff80bb569a;
  if (param_2 < 0xc0206e03) {
    if (param_2 != 0xc0186e02) {
      if (param_2 != 0xc0186e04) {
LAB_ffffffff80bb59c1:
        printf("%s %d : Invalid command. %lu\n","nsfs_ioctl",0x2e2,param_2);
LAB_ffffffff80bb5a27:
        uVar6 = 0x16;
        goto LAB_ffffffff80bb569a;
      }
      local_840 = (char *)0x0;
      if (*param_3 == 0) goto LAB_ffffffff80bb5a27;
      pcVar10 = malloc(0x400);
      lVar7 = *param_3;
      copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
      uVar3 = copyinstr(lVar7,pcVar10,0x400,local_838);
      if (uVar3 == 0) {
        uVar3 = nsfs_realpath(pcVar10,&local_840,&DAT_ffffffff81cf6740);
        if (uVar3 != 0) {
          pcVar11 = "%s:%d nsfs_realpath() failed %d\n";
          uVar9 = 0x294;
          goto LAB_ffffffff80bb5c52;
        }
        free(pcVar10);
        pcVar10 = local_840;
        local_840 = (char *)0x0;
        NDINIT_ALL(local_438,0,0x4000144,1,pcVar10,0xffffff9c,0,0,*in_GS_OFFSET);
        uVar3 = namei(local_438);
        if (uVar3 == 0) {
          NDFREE(local_438,0xffffffdf);
          if ((*(undefined **)(local_3d8 + 8) == PTR_PTR_ffffffff81c951b0) ||
             (*(undefined **)(local_3d8 + 8) == PTR_PTR_ffffffff81c951b8)) {
            lVar7 = *(long *)(local_3d8 + 0x18);
            vfs_ref(lVar7);
            vput(local_3d8);
            uVar3 = vfs_busy_750750(lVar7,0);
            vfs_rel(lVar7);
            if (uVar3 == 0) {
              uVar3 = FUN_ffffffff80912890
                                (*(long *)(lVar7 + 0x298) + 0x38,0,param_3[1],param_3[2],0);
              uVar6 = (ulong)uVar3;
              if (uVar3 != 0) {
                printf("%s:%d nsfs_filter_make failed %d\n","nsfs_ioctl_set_gexcl",0x2b9,uVar6);
              }
              vfs_unbusy(lVar7);
            }
            else {
              uVar6 = (ulong)uVar3;
              printf("%s:%d vfs_busy() failed %d\n","nsfs_ioctl_set_gexcl",0x2b2,uVar3);
            }
          }
          else {
            vput();
            printf("%s:%d path %s is not nsfs\n","nsfs_ioctl_set_gexcl",0x2a6,pcVar10);
            uVar6 = 0x16;
          }
        }
        else {
          uVar6 = (ulong)uVar3;
          printf("%s:%d namei(%s) failed %d\n","nsfs_ioctl_set_gexcl",0x29f,pcVar10,uVar3);
        }
        if (pcVar10 == (char *)0x0) goto LAB_ffffffff80bb569a;
      }
      else {
        pcVar11 = "%s:%d copyinstr() failed %d\n";
        uVar9 = 0x28e;
LAB_ffffffff80bb5c52:
        uVar6 = (ulong)uVar3;
        printf(pcVar11,"nsfs_ioctl_set_gexcl",uVar9,uVar3);
      }
LAB_ffffffff80bb61f4:
      free(pcVar10);
      goto LAB_ffffffff80bb569a;
    }
    local_848 = (char *)0x0;
    local_850 = (char *)0x0;
    local_858 = 0;
    lVar7 = *param_3;
    if (lVar7 == 0) {
      printf("%s:%d path must be set\n","nsfs_ioctl_rdct_get_stats",0x1dc);
      uVar6 = 0x16;
    }
    else {
      copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
      uVar3 = copyinstr(lVar7,local_438,0x400,&local_840);
      if (uVar3 == 0) {
        uVar3 = nsfs_path2mntroot(local_438,&local_858,&local_848,&local_850,0,0);
        if (uVar3 == 0) {
          if (local_850 != (char *)0x0) {
            free(local_850);
            local_850 = (char *)0x0;
          }
          if ((*(undefined **)(local_858 + 8) == PTR_PTR_ffffffff81c951b0) ||
             (*(undefined **)(local_858 + 8) == PTR_PTR_ffffffff81c951b8)) {
            if (*(uint *)(param_3 + 2) == 0) {
              bzero(local_838,0x18);
            }
            else {
              uVar6 = 0x16;
              if (0x100 < *(uint *)(param_3 + 2)) goto LAB_ffffffff80bb6242;
              bzero(local_838,0x18);
              local_830 = param_3[1];
              local_828 = (undefined4)param_3[2];
            }
            uVar3 = FUN_ffffffff80c68080
                              (*(undefined8 *)(*(long *)(local_858 + 0x10) + 0x50),
                               &LAB_ffffffff80476618,local_838);
            uVar6 = (ulong)uVar3;
            if (uVar3 == 0) {
              *(undefined4 *)(param_3 + 2) = local_838[0];
            }
          }
          else {
            printf("%s:%d not nsfs dst %s\n","nsfs_ioctl_rdct_get_stats",0x1f2,local_438);
            uVar6 = 0x16;
          }
        }
        else {
          uVar6 = (ulong)uVar3;
          printf("%s:%d nsfs_path2mntroot %s failed %d\n","nsfs_ioctl_rdct_get_stats",0x1e9,
                 local_438,uVar3);
        }
      }
      else {
        uVar6 = (ulong)uVar3;
        printf("%s:%d copyinstr failed %d\n","nsfs_ioctl_rdct_get_stats",0x1e3,uVar3);
      }
LAB_ffffffff80bb6242:
      if (local_858 != 0) {
        vrele();
      }
    }
    if (local_850 == (char *)0x0) goto LAB_ffffffff80bb569a;
    pcVar10 = local_850;
  }
  else {
    if (param_2 == 0xc0206e03) {
      local_840 = (char *)0x0;
      local_848 = (char *)0x0;
      local_850 = (char *)0x0;
      local_858 = 0;
      if ((int)param_3[2] - 1U < 3) {
        if (2 < *(uint *)((long)param_3 + 0x14)) {
          pcVar10 = "%s:%d invalid scope %d\n";
          uVar9 = 0x233;
          goto LAB_ffffffff80bb5a68;
        }
        if ((int)param_3[3] - 4U < 0xfffffffb) {
          pcVar10 = "%s:%d invalid budgetid %d\n";
          uVar9 = 0x241;
          goto LAB_ffffffff80bb5a68;
        }
        lVar7 = *param_3;
        if (lVar7 == 0) {
          printf("%s:%d path must be set\n","nsfs_ioctl_virt_create",0x247);
          goto LAB_ffffffff80bb5a6f;
        }
        copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
        uVar3 = copyinstr(lVar7,local_438,0x400,local_838);
        if (uVar3 == 0) {
          uVar3 = nsfs_path2mntroot(local_438,&local_850,&local_840,&local_848,0,0);
          if (uVar3 == 0) {
            if ((*(undefined **)(local_850 + 8) != PTR_PTR_ffffffff81c951b0) &&
               (*(undefined **)(local_850 + 8) != PTR_PTR_ffffffff81c951b8)) {
              printf("%s:%d not nsfs dst %s\n","nsfs_ioctl_virt_create",0x259,local_438);
              goto LAB_ffffffff80bb5a6f;
            }
            uVar3 = FUN_ffffffff80c67d70
                              (*(undefined8 *)(*(long *)(local_850 + 0x10) + 0x50),local_840,1,
                               &local_858);
            if (uVar3 == 0) {
              lVar7 = FUN_ffffffff80c683b0();
              *(int *)(lVar7 + 0xc) = (int)param_3[2];
              *(undefined4 *)(lVar7 + 0x10) = 2;
              *(int *)(lVar7 + 0x14) = (int)param_3[1];
              *(undefined4 *)(lVar7 + 0x18) = *(undefined4 *)((long)param_3 + 0x14);
              *(int *)(lVar7 + 0x1c) = (int)param_3[3];
              uVar3 = FUN_ffffffff80c68410(local_858,lVar7);
              uVar6 = (ulong)uVar3;
              if (uVar3 != 0) {
                printf("%s:%d failed to place rdct data %s err%d\n","nsfs_ioctl_virt_create",0x26d,
                       local_840,uVar3);
              }
              FUN_ffffffff80c67b30(lVar7);
              goto LAB_ffffffff80bb5a74;
            }
            pcVar11 = "%s:%d failed to lookup rdct %s err%d\n";
            uVar9 = 0x260;
            pcVar10 = local_840;
          }
          else {
            pcVar11 = "%s:%d nsfs_path2mntroot %s failed %d\n";
            uVar9 = 0x254;
            pcVar10 = local_438;
          }
          uVar6 = (ulong)uVar3;
          printf(pcVar11,"nsfs_ioctl_virt_create",uVar9,pcVar10,uVar3);
        }
        else {
          uVar6 = (ulong)uVar3;
          printf("%s:%d copyinstr failed %d\n","nsfs_ioctl_virt_create",0x24e,uVar3);
        }
      }
      else {
        pcVar10 = "%s:%d invalid rdct type %d\n";
        uVar9 = 0x228;
LAB_ffffffff80bb5a68:
        printf(pcVar10,"nsfs_ioctl_virt_create",uVar9);
LAB_ffffffff80bb5a6f:
        uVar6 = 0x16;
      }
LAB_ffffffff80bb5a74:
      if (local_858 != 0) {
        FUN_ffffffff80c679c0();
      }
      pcVar10 = local_848;
      if (local_850 != (char *)0x0) {
        vrele();
        pcVar10 = local_848;
      }
    }
    else {
      if (param_2 == 0xc0406e01) {
        local_840 = (char *)0x0;
        local_848 = (char *)0x0;
        local_850 = (char *)0x0;
        local_858 = 0;
        lVar7 = param_3[1];
        if (lVar7 == 0) {
          printf("%s:%d dst must be set\n","nsfs_ioctl_rdct_delete",0x166);
          goto LAB_ffffffff80bb5a27;
        }
        copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
        uVar3 = copyinstr(lVar7,local_438,0x400,local_838);
        if (uVar3 == 0) {
          uVar3 = nsfs_path2mntroot(local_438,&local_850,&local_840,&local_848,0,0);
          if (uVar3 == 0) {
            if ((*(undefined **)(local_850 + 8) != PTR_PTR_ffffffff81c951b0) &&
               (*(undefined **)(local_850 + 8) != PTR_PTR_ffffffff81c951b8)) {
              printf("%s:%d not nsfs dst %s\n","nsfs_ioctl_rdct_delete",0x177,local_438);
              uVar6 = 0x16;
              goto LAB_ffffffff80bb61bf;
            }
            uVar6 = 0;
            uVar3 = FUN_ffffffff80c67d70
                              (*(undefined8 *)(*(long *)(local_850 + 0x10) + 0x50),local_840,0,
                               &local_858);
            if (uVar3 == 0) {
              uVar3 = FUN_ffffffff80c684c0(local_858);
              if (uVar3 == 0) goto LAB_ffffffff80bb61bf;
              pcVar10 = "%s:%d failed to clear rdct data %s err%d\n";
              uVar9 = 0x184;
            }
            else {
              pcVar10 = "%s:%d failed to lookup rdct %s err%d\n";
              uVar9 = 0x17e;
            }
            pcVar11 = local_840;
          }
          else {
            pcVar10 = "%s:%d nsfs_path2mntroot %s failed %d\n";
            uVar9 = 0x172;
            pcVar11 = local_438;
          }
          uVar6 = (ulong)uVar3;
          printf(pcVar10,"nsfs_ioctl_rdct_delete",uVar9,pcVar11,uVar3);
        }
        else {
          uVar6 = (ulong)uVar3;
          printf("%s:%d copyinstr failed %d\n","nsfs_ioctl_rdct_delete",0x16c,uVar3);
        }
LAB_ffffffff80bb61bf:
        if (local_858 != 0) {
          FUN_ffffffff80c679c0();
        }
        if (local_850 != (char *)0x0) {
          vrele();
        }
        pcVar10 = local_848;
        if (local_848 == (char *)0x0) goto LAB_ffffffff80bb569a;
        goto LAB_ffffffff80bb61f4;
      }
      if (param_2 != 0xc0406e00) goto LAB_ffffffff80bb59c1;
      local_848 = (char *)0x0;
      local_850 = (char *)0x0;
      local_858 = 0;
      local_860 = 0;
      local_868 = 0;
      local_870 = 0;
      local_878 = 0;
      local_880 = 0;
      local_888 = 0;
      if ((int)param_3[3] - 1U < 3) {
        if (2 < *(uint *)((long)param_3 + 0x1c)) {
          pcVar10 = "%s:%d invalid scope %d\n";
          uVar9 = 0xae;
          goto LAB_ffffffff80bb5ac4;
        }
        if ((int)param_3[4] - 4U < 0xfffffffb) {
          pcVar10 = "%s:%d invalid budgetid %d\n";
          uVar9 = 0xbc;
          goto LAB_ffffffff80bb5ac4;
        }
        lVar7 = *param_3;
        iVar5 = 2;
        if (lVar7 == 0) {
LAB_ffffffff80bb60a1:
          pcVar10 = (char *)0x0;
LAB_ffffffff80bb60a4:
          lVar7 = param_3[1];
          if (lVar7 == 0) {
            printf("%s:%d dst must be set\n","nsfs_ioctl_rdct_create",0xfb);
            goto LAB_ffffffff80bb5acb;
          }
          copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
          uVar3 = copyinstr(lVar7,local_838,0x400,&local_840);
          if (uVar3 != 0) {
            uVar9 = 0x102;
            goto LAB_ffffffff80bb60f6;
          }
          uVar3 = nsfs_path2mntroot(local_838,&local_860,&local_848,&local_850,&local_878,&local_880
                                   );
          lVar8 = local_860;
          lVar7 = local_870;
          if (uVar3 != 0) {
            pcVar11 = "%s:%d nsfs_path2mntroot %s failed %d\n";
            uVar9 = 0x108;
            pcVar10 = (char *)local_838;
LAB_ffffffff80bb6178:
LAB_ffffffff80bb617b:
            uVar6 = (ulong)uVar3;
            printf(pcVar11,"nsfs_ioctl_rdct_create",uVar9,pcVar10,uVar3);
            goto LAB_ffffffff80bb5ad0;
          }
          if ((*(undefined **)(local_860 + 8) == PTR_PTR_ffffffff81c951b0) ||
             (*(undefined **)(local_860 + 8) == PTR_PTR_ffffffff81c951b8)) {
            if (((local_878 != 0 && local_870 != 0) && (int)param_3[3] == 1) &&
               (iVar4 = FUN_ffffffff80bb5400(local_878,local_870), iVar4 != 0)) {
              *(undefined4 *)(param_3 + 3) = 2;
            }
            if ((local_880 == 0 || lVar7 == 0) ||
               (iVar4 = FUN_ffffffff80bb5400(local_880,lVar7), iVar4 == 0)) {
              uVar3 = FUN_ffffffff80c67d70
                                (*(undefined8 *)(*(long *)(lVar8 + 0x10) + 0x50),local_848,1,
                                 &local_888);
              if (uVar3 != 0) {
                pcVar11 = "%s:%d failed to lookup rdct %s err%d\n";
                uVar9 = 0x123;
                pcVar10 = local_848;
                goto LAB_ffffffff80bb6178;
              }
              lVar7 = FUN_ffffffff80c683b0();
              *(int *)(lVar7 + 0xc) = (int)param_3[3];
              *(int *)(lVar7 + 0x10) = iVar5;
              *(int *)(lVar7 + 0x14) = (int)param_3[2];
              *(undefined4 *)(lVar7 + 0x18) = *(undefined4 *)((long)param_3 + 0x1c);
              *(int *)(lVar7 + 0x1c) = (int)param_3[4];
              *(long *)(lVar7 + 0x20) = local_858;
              *(long *)(lVar7 + 0x28) = local_868;
              local_868 = 0;
              local_858 = 0;
              uVar3 = FUN_ffffffff80912890(lVar7 + 0x38,param_3[5],param_3[6],param_3[7],0);
              if (uVar3 == 0) {
                uVar2 = 0x1b4;
                if (iVar5 == 2) {
                  *(undefined2 *)(lVar7 + 0x30) = 0x1fd;
                  if (((local_880 == local_860) && (lVar8 = strrchr(local_838,0x2f), lVar8 != 0)) &&
                     (iVar5 = strncmp(lVar8 + 1,"sce_sys",8), iVar5 == 0)) {
                    uVar2 = 0x1c0;
                    goto LAB_ffffffff80bb677e;
                  }
                }
                else {
LAB_ffffffff80bb677e:
                  *(undefined2 *)(lVar7 + 0x30) = uVar2;
                }
                uVar3 = FUN_ffffffff80c68410(local_888,lVar7);
                if (uVar3 == 0) {
                  uVar6 = 0;
                }
                else {
                  uVar6 = (ulong)uVar3;
                  printf("%s:%d failed to place rdct data %s err%d\n","nsfs_ioctl_rdct_create",0x146
                         ,local_848,uVar3);
                }
              }
              else {
                uVar6 = (ulong)uVar3;
                printf("%s:%d failed to make filter err%d\n","nsfs_ioctl_rdct_create",0x135,uVar3);
              }
              FUN_ffffffff80c67b30(lVar7);
              goto LAB_ffffffff80bb5ad0;
            }
            printf("%s:%d src %s is parent of the dst %s\n","nsfs_ioctl_rdct_create",0x11c,pcVar10,
                   local_838);
          }
          else {
            printf("%s:%d not nsfs dst %s\n","nsfs_ioctl_rdct_create",0x10d,local_838);
          }
          goto LAB_ffffffff80bb5acb;
        }
        copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
        uVar3 = copyinstr(lVar7,local_438,0x400,&local_840);
        if (uVar3 == 0) {
          if ((local_438[0] == '\0') ||
             (iVar4 = strncmp(local_438,&DAT_ffffffff8157abe0,5), iVar4 == 0))
          goto LAB_ffffffff80bb60a1;
          iVar4 = strncmp(local_438,"/host",6);
          if (iVar4 == 0) {
            pcVar11 = "%s:%d changing %s to none\n";
            uVar9 = 0xce;
LAB_ffffffff80bb6457:
            pcVar10 = (char *)0x0;
            printf(pcVar11,"nsfs_ioctl_rdct_create",uVar9,local_438);
            goto LAB_ffffffff80bb60a4;
          }
          iVar4 = strncmp(local_438,"/mnt/workspace/system_managed/{",0x1f);
          if ((iVar4 == 0) && (uVar6 = FUN_ffffffff8064dd10(local_438,0x400), uVar6 < 0x46)) {
            pcVar11 = "%s:%d changing %s to empty\n";
            uVar9 = 0xd4;
            goto LAB_ffffffff80bb6457;
          }
          if ((int)param_3[3] != 3) {
            pcVar10 = local_438;
            uVar3 = nsfs_path2mntroot(pcVar10,&local_858,&local_848,&local_850,&local_870,0);
            if (uVar3 != 0) {
              pcVar11 = "%s:%d nsfs_path2mntroot %s failed %d\n";
              pcVar10 = local_438;
              uVar9 = 0xe0;
              goto LAB_ffffffff80bb6178;
            }
            if (local_870 == 0) {
              printf("%s:%d src doesn\'t exist %s\n","nsfs_ioctl_rdct_create",0xe6,local_438);
              uVar6 = 2;
              goto LAB_ffffffff80bb5ad0;
            }
            iVar5 = *(int *)(local_870 + 0x1d4);
            FUN_ffffffff80803520();
            uVar3 = FUN_ffffffff808035d0(0,local_848,&local_868);
            if (uVar3 == 0) {
              free(local_850);
              local_850 = (char *)0x0;
              goto LAB_ffffffff80bb60a4;
            }
            pcVar11 = "%s:%d nsfs_path_from_str %s failed %d\n";
            uVar9 = 0xf1;
            pcVar10 = local_848;
            goto LAB_ffffffff80bb617b;
          }
          printf("%s %d : src should be none for HIDDEN redirect. %s\n","nsfs_ioctl_rdct_create",
                 0xd9,local_438);
          uVar6 = 0;
        }
        else {
          uVar9 = 0xc4;
LAB_ffffffff80bb60f6:
          uVar6 = (ulong)uVar3;
          printf("%s:%d copyinstr failed %d\n","nsfs_ioctl_rdct_create",uVar9,uVar3);
        }
      }
      else {
        pcVar10 = "%s:%d invalid rdct type %d\n";
        uVar9 = 0xa3;
LAB_ffffffff80bb5ac4:
        printf(pcVar10,"nsfs_ioctl_rdct_create",uVar9);
LAB_ffffffff80bb5acb:
        uVar6 = 0x16;
      }
LAB_ffffffff80bb5ad0:
      if (local_888 != 0) {
        FUN_ffffffff80c679c0();
      }
      if (local_868 != 0) {
        FUN_ffffffff808033c0();
      }
      if (local_880 != 0) {
        vrele();
      }
      if (local_878 != 0) {
        vrele();
      }
      if (local_870 != 0) {
        vrele();
      }
      if (local_860 != 0) {
        vrele();
      }
      pcVar10 = local_850;
      if (local_858 != 0) {
        vrele();
        pcVar10 = local_850;
      }
    }
    if (pcVar10 == (char *)0x0) goto LAB_ffffffff80bb569a;
  }
  free(pcVar10);
LAB_ffffffff80bb569a:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar6;
}

