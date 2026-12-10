// ioctl__pfsctldev @ ffffffff805341e0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg | other evidence: pfsctldev_ioctl (cdevsw) */

ulong ioctl__pfsctldev(undefined8 param_1,long param_2,long *param_3,undefined8 param_4,long param_5
                      )

{
  int iVar1;
  long lVar2;
  code *pcVar3;
  uint uVar4;
  int iVar5;
  ulong uVar6;
  long lVar7;
  long lVar8;
  ulong uVar9;
  int iVar10;
  undefined8 uVar11;
  char *pcVar12;
  char *pcVar13;
  undefined8 *in_GS_OFFSET;
  undefined8 local_688;
  undefined **local_680;
  long local_678;
  undefined4 local_670;
  undefined1 local_668 [96];
  long local_608;
  undefined4 local_448 [4];
  char local_438 [1024];
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar6 = priv_check(param_5,0x2ab);
  if ((int)uVar6 != 0) goto LAB_ffffffff8053421d;
  if (param_2 < 0x8080910f) {
    if (param_2 < 0x80109115) {
      if (param_2 < 0x80089113) {
        if (param_2 == 0x2000910d) {
          FUN_ffffffff809b0490();
          uVar6 = 0;
          goto LAB_ffffffff8053421d;
        }
        if (param_2 == 0x2000910e) {
          FUN_ffffffff80c31f50();
          uVar6 = 0;
          goto LAB_ffffffff8053421d;
        }
LAB_ffffffff8053460d:
        printf("%s(%d)\t***ERR*** No such ioctl for me!\n","pfsctl_ioctl",0x20a);
        uVar6 = 0xfffffffd;
        goto LAB_ffffffff8053421d;
      }
      if (param_2 == 0x80089113) {
        lVar8 = *param_3;
        copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
        uVar6 = copyinstr(lVar8,local_438,0x400,0);
        if ((int)uVar6 == 0) {
          uVar6 = pfs_trim_unused_block(local_438,param_5);
          goto LAB_ffffffff8053421d;
        }
        uVar11 = 0xec;
        goto LAB_ffffffff80534731;
      }
      if (param_2 != 0x8010910c) goto LAB_ffffffff8053460d;
      uVar6 = pfs_sbram_set_slotid((int)*param_3,param_3[1]);
      if ((int)uVar6 == 0) {
LAB_ffffffff805348cf:
        uVar6 = 0;
        goto LAB_ffffffff8053421d;
      }
      pcVar12 = "%s(%d)\t***ERR*** pfs_ioctl_sbram_setslotid_arg failed(%d)\n";
      uVar11 = 0x19f;
      uVar9 = uVar6 & 0xffffffff;
    }
    else {
      if (0x80189111 < param_2) {
        if ((param_2 != 0x80189112) && (param_2 != 0x80209118)) goto LAB_ffffffff8053460d;
        local_688 = 0;
        lVar8 = param_3[1];
        lVar7 = *param_3;
        iVar5 = (int)param_3[2];
        if (param_2 == 0x80209118) {
          lVar2 = param_3[3];
          copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
          uVar6 = copyout(&local_688,lVar2,8);
          if ((int)uVar6 == 0) goto LAB_ffffffff805345c8;
          pcVar13 = "%s(%d)\t***ERR*** %s: copyout failed(%d)\n";
          uVar11 = 0x9e;
LAB_ffffffff80534a41:
          pcVar12 = "pfsctl_ioctl";
          goto LAB_ffffffff80534a44;
        }
LAB_ffffffff805345c8:
        uVar6 = 0x16;
        if (iVar5 - 0x8001U < 0xffff8000) goto LAB_ffffffff8053421d;
        uVar6 = FUN_ffffffff80534f40(lVar7,local_438);
        if ((int)uVar6 != 0) {
          uVar11 = 0xb3;
          goto LAB_ffffffff80534731;
        }
        uVar11 = __cap_rights_init(0,local_448,0x200000000080000,0);
        NDINIT_ALL(local_668,0,0x4000104,1,local_438,0xffffff9c,0,uVar11,param_5);
        uVar6 = namei(local_668);
        if ((int)uVar6 != 0) {
          pcVar13 = "%s(%d)\t***ERR*** %s: namei failed(%d)\n";
          uVar11 = 0xbd;
          goto LAB_ffffffff80534a41;
        }
        NDFREE(local_668,0xffffffdf);
        local_680 = &PTR_s_vop_unlock_ffffffff81d1d448;
        local_678 = local_608;
        local_670 = 0;
        VOP_UNLOCK_APV(*(undefined8 *)(local_608 + 8),&local_680);
        __lockmgr_args(&DAT_ffffffff837eb470,0x80000,0,0,0,0,0,0);
        lVar7 = FUN_ffffffff80b60f50(local_608);
        if (lVar7 == 0) {
          uVar4 = pfs_param_write_nm(local_438,lVar8,iVar5,&local_688,param_5);
LAB_ffffffff80534edc:
          uVar6 = (ulong)uVar4;
        }
        else {
          uVar4 = pfs_param_write(lVar7,lVar8,iVar5);
          uVar6 = 0;
          if (uVar4 != 0) {
            local_688 = 0xff;
            goto LAB_ffffffff80534edc;
          }
        }
        lVar8 = local_608;
        if (param_2 == 0x80209118) {
LAB_ffffffff80534e75:
          FUN_ffffffff80534f00(&local_688,param_3[3]);
          local_608 = lVar8;
        }
LAB_ffffffff80534e85:
        __lockmgr_args(&DAT_ffffffff837eb470,0x100000,0,0,0,0,0,0);
        vrele(local_608);
        goto LAB_ffffffff8053421d;
      }
      if (param_2 == 0x80109115) {
        iVar5 = (int)param_3[1];
        iVar1 = *(int *)((long)param_3 + 0xc);
        lVar8 = *param_3;
        copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
        uVar6 = copyinstr(lVar8,local_438,0x400,0);
        if ((int)uVar6 == 0) {
          iVar10 = iVar5;
          if ((iVar1 == 0) && (iVar10 = 0, iVar5 == 0)) {
            printf("%s(%d)\t***ERR*** Invalid param blocks=%u is_cow=%d\n","pfsctl_ioctl",0x200,0,0)
            ;
            uVar6 = 0x16;
          }
          else {
            uVar6 = pfs_convert_cow(local_438,iVar5,iVar10,*in_GS_OFFSET);
          }
          goto LAB_ffffffff8053421d;
        }
        uVar11 = 0x1f8;
        goto LAB_ffffffff80534731;
      }
      if (param_2 != 0x8018910b) goto LAB_ffffffff8053460d;
      if ((char)param_3[2] == '\x01') {
        uVar4 = pfs_sbram_remove_slot_by_offset(param_3[1]);
LAB_ffffffff805348c9:
        uVar9 = (ulong)uVar4;
        if (uVar4 == 0) goto LAB_ffffffff805348cf;
      }
      else {
        if ((char)param_3[2] == '\0') {
          uVar4 = pfs_sbram_remove_slot_by_id((int)*param_3);
          goto LAB_ffffffff805348c9;
        }
        printf("%s(%d)\t***ERR*** Invalid search_by = %d\n","pfsctl_ioctl",0x188);
        uVar9 = 0x16;
      }
      pcVar12 = "%s(%d)\t***ERR*** pfs_sbram_remove_slot failed(%d)\n";
      uVar11 = 399;
      uVar6 = uVar9;
    }
    printf(pcVar12,"pfsctl_ioctl",uVar11,uVar9);
  }
  else {
    if (0xc0209109 < param_2) {
      if (param_2 != 0xc020910a) {
        if (param_2 != 0xc0209117) {
          if (param_2 != 0xc0209116) goto LAB_ffffffff8053460d;
          goto LAB_ffffffff80534390;
        }
        iVar5 = (int)param_3[2];
        uVar6 = 0x16;
        if (0x8000 < iVar5 || iVar5 == 0) goto LAB_ffffffff8053421d;
        lVar8 = param_3[1];
        uVar6 = FUN_ffffffff80534f40(*param_3,local_438);
        if ((int)uVar6 == 0) {
          uVar6 = FUN_ffffffff80534f80(param_3[3],local_668);
          if ((int)uVar6 == 0) {
            uVar6 = pfs_ps4_blk_bitmap_read(local_438,lVar8,iVar5,local_668,*in_GS_OFFSET);
          }
          else {
            printf("%s(%d)\t***ERR*** Invalid key: %p\n","pfsctl_ioctl",0x1e4,param_3[3]);
          }
          goto LAB_ffffffff8053421d;
        }
        uVar11 = 0x1de;
        goto LAB_ffffffff80534731;
      }
      lVar8 = *param_3;
      copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
      uVar6 = copyinstr(lVar8,local_438,0x400,0);
      if ((int)uVar6 != 0) goto LAB_ffffffff8053421d;
      local_448[0] = 0x10001;
      NDINIT_ALL(local_668,0,0x140,1,local_438,0xffffff9c,0,0,*in_GS_OFFSET);
      uVar6 = vn_open(local_668,local_448,0,0);
      if ((int)uVar6 == 0) {
        uVar6 = pfs_sbram_add_slot(local_608,param_3[1],param_3[2],param_3 + 3);
        if ((int)uVar6 != 0) {
          printf("%s(%d)\t***ERR*** pfs_sbram_add_slot failed(%d)\n","pfsctl_ioctl",0x16c,
                 uVar6 & 0xffffffff);
        }
        NDFREE(local_668,0xffffffdf);
        local_680 = &PTR_s_vop_unlock_ffffffff81d1d448;
        local_678 = local_608;
        local_670 = 0;
        VOP_UNLOCK_APV(*(undefined8 *)(local_608 + 8),&local_680);
        vn_close(local_608,local_448[0],*(undefined8 *)(param_5 + 0x140),param_5);
        goto LAB_ffffffff8053421d;
      }
      pcVar13 = "%s(%d)\t***ERR*** Can\'t open:%s(%d)\n";
      pcVar12 = local_438;
      uVar11 = 0x165;
LAB_ffffffff80534a44:
      printf(pcVar13,"pfsctl_ioctl",uVar11,pcVar12,uVar6 & 0xffffffff);
      goto LAB_ffffffff8053421d;
    }
    if (param_2 - 0x8080910fU < 2) {
      lVar8 = param_3[0xf];
      copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
      uVar6 = copyinstr(lVar8,local_438,0x400,0);
      local_680 = (undefined **)CONCAT44(local_680._4_4_,(int)uVar6);
      if ((int)uVar6 == 0) {
        uVar11 = 2;
        if (param_2 != 0x80809110) {
          uVar11 = 1;
          *(undefined4 *)(param_3 + 0xe) = 0;
        }
        *param_3 = (long)local_668;
        uVar4 = *(uint *)(param_3 + 7);
        uVar6 = (ulong)uVar4;
        if (uVar6 == 0) {
          local_680 = (undefined **)CONCAT44(local_680._4_4_,0x16);
          printf("%s(%d)\t***ERR*** a_pArg->m_opt.m_nBlockSize == 0\n","pfsctl_ioctl",0x111);
          uVar6 = (ulong)local_680 & 0xffffffff;
        }
        else if ((ulong)param_3[1] < 0x7d00000001) {
          uVar9 = (uVar6 - 1) + param_3[1];
          if (uVar9 >> 0x20 == 0) {
            uVar9 = uVar9 & 0xffffffff;
          }
          param_3[3] = uVar9 / uVar6;
          if (((uVar4 + 0xfdffffff < 0xfe000fff) || (1 < (uint)POPCOUNT(uVar4))) ||
             (uVar9 / uVar6 < 2)) {
            printf("%s(%d)\t***ERR*** Invalid block size\n","pfsctl_ioctl",0x13e);
            local_680 = (undefined **)CONCAT44(local_680._4_4_,0x16);
            uVar6 = 0x16;
          }
          else {
            lVar8 = FUN_ffffffff80591e70(local_438,0x222,0x1ff,&local_680);
            if (lVar8 == 0) {
              printf("%s(%d)\t***ERR*** Can\'t open:%s(%d)\n","pfsctl_ioctl",0x146,local_438,
                     (ulong)local_680 & 0xffffffff);
              uVar6 = (ulong)local_680 & 0xffffffff;
            }
            else {
              iVar5 = FUN_ffffffff80e33410(lVar8,param_3,uVar11);
              if (iVar5 != 0) {
                iVar5 = 0x58;
                if (*(int *)(*param_3 + 0x20c) != 0) {
                  iVar5 = *(int *)(*param_3 + 0x20c);
                }
                local_680 = (undefined **)CONCAT44(local_680._4_4_,iVar5);
                printf("%s(%d)\t***ERR*** pfs format failed(%d)\n","pfsctl_ioctl",0x14d);
              }
              FUN_ffffffff80592120(lVar8,0);
              uVar6 = (ulong)local_680 & 0xffffffff;
            }
          }
        }
        else {
          local_680 = (undefined **)CONCAT44(local_680._4_4_,0x16);
          printf("%s(%d)\t***ERR*** VolumeSize(0x%lx) is too large.","pfsctl_ioctl",0x117);
          uVar6 = (ulong)local_680 & 0xffffffff;
        }
        goto LAB_ffffffff8053421d;
      }
      uVar11 = 0xfe;
    }
    else {
      if (param_2 == 0xc0189111) {
LAB_ffffffff80534390:
        local_688 = 0;
        lVar8 = param_3[1];
        lVar7 = *param_3;
        iVar5 = (int)param_3[2];
        if (param_2 == 0xc0209116) {
          lVar2 = param_3[3];
          copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
          uVar6 = copyout(&local_688,lVar2,8);
          if ((int)uVar6 != 0) {
            pcVar13 = "%s(%d)\t***ERR*** %s: copyout failed(%d)\n";
            uVar11 = 0x46;
            goto LAB_ffffffff80534a41;
          }
        }
        uVar6 = 0x16;
        if (iVar5 - 0x8001U < 0xffff8000) goto LAB_ffffffff8053421d;
        uVar6 = FUN_ffffffff80534f40(lVar7,local_438);
        if ((int)uVar6 != 0) {
          uVar11 = 0x5b;
          goto LAB_ffffffff80534731;
        }
        uVar11 = __cap_rights_init(0,local_448,0x200000000080000,0);
        NDINIT_ALL(local_668,0,0x4000104,1,local_438,0xffffff9c,0,uVar11,param_5);
        uVar6 = namei(local_668);
        if ((int)uVar6 != 0) {
          pcVar13 = "%s(%d)\t***ERR*** %s: namei failed(%d)\n";
          uVar11 = 0x65;
          goto LAB_ffffffff80534a41;
        }
        NDFREE(local_668,0xffffffdf);
        local_680 = &PTR_s_vop_unlock_ffffffff81d1d448;
        local_678 = local_608;
        local_670 = 0;
        VOP_UNLOCK_APV(*(undefined8 *)(local_608 + 8),&local_680);
        __lockmgr_args(&DAT_ffffffff837eb470,0x80000,0,0,0,0,0,0);
        lVar7 = FUN_ffffffff80b60f50(local_608);
        if (lVar7 == 0) {
          uVar4 = pfs_param_read_nm(local_438,lVar8,iVar5,&local_688,param_5);
LAB_ffffffff80534e67:
          uVar6 = (ulong)uVar4;
        }
        else {
          uVar4 = pfs_param_read(lVar7,lVar8,iVar5);
          uVar6 = 0;
          if (uVar4 != 0) {
            local_688 = 0xff;
            goto LAB_ffffffff80534e67;
          }
        }
        lVar8 = local_608;
        if (param_2 == 0xc0209116) goto LAB_ffffffff80534e75;
        goto LAB_ffffffff80534e85;
      }
      if (param_2 != 0xc0189114) goto LAB_ffffffff8053460d;
      iVar5 = (int)param_3[2];
      uVar6 = 0x16;
      if (0x8000 < iVar5 || iVar5 == 0) goto LAB_ffffffff8053421d;
      lVar8 = param_3[1];
      uVar6 = FUN_ffffffff80534f40(*param_3,local_438);
      if ((int)uVar6 == 0) {
        uVar6 = pfs_blk_bitmap_read(local_438,lVar8,iVar5,*in_GS_OFFSET);
        goto LAB_ffffffff8053421d;
      }
      uVar11 = 0x1c5;
    }
LAB_ffffffff80534731:
    printf("%s(%d)\t***ERR*** Invalid file path name\n","pfsctl_ioctl",uVar11);
  }
LAB_ffffffff8053421d:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar6;
}

