// ioctl__aout @ ffffffff80a3be10  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__aout(long param_1,ulong param_2,uint *param_3,undefined8 param_4,undefined8 param_5)

{
  byte bVar1;
  undefined8 uVar2;
  code *pcVar3;
  bool bVar4;
  bool bVar5;
  char cVar6;
  undefined4 uVar7;
  int iVar8;
  uint uVar9;
  long lVar10;
  long lVar11;
  ulong uVar12;
  long *plVar13;
  long lVar14;
  uint uVar15;
  uint uVar16;
  long lVar17;
  uint uVar18;
  long *plVar19;
  ulong *in_GS_OFFSET;
  bool bVar20;
  ulong local_80;
  long local_48;
  long local_40;
  long local_38;
  
  uVar2 = DAT_ffffffff83c6e8f0;
  local_38 = __stack_chk_guard;
  uVar7 = snd_unit2u(*(undefined4 *)(param_1 + 0x58));
  lVar10 = devclass_get_softc(uVar2,uVar7);
  local_80 = 9;
  if ((((lVar10 == 0) || (*(long *)(lVar10 + 0xa0) == 0)) ||
      ((*(uint *)(lVar10 + 0x44) & 0x88) != 0x80)) || (*(long *)(param_1 + 0xa8) == 0))
  goto LAB_ffffffff80a3c00b;
  bVar5 = true;
  if (((*(uint *)(lVar10 + 0x44) & 0x40) == 0) &&
     ((DAT_ffffffff83778910 & 0xfffffffffffffff8) != *in_GS_OFFSET)) {
    bVar5 = false;
    mtx_lock_flags(&DAT_ffffffff83778910,0,0,0);
  }
  uVar2 = DAT_ffffffff83c6e8f0;
  cVar6 = (char)(param_2 >> 8);
  if (cVar6 == 'X') {
    mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
    uVar9 = *(uint *)(lVar10 + 0x44);
    if ((uVar9 & 0x20) != 0) {
      do {
        _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
        uVar9 = *(uint *)(lVar10 + 0x44);
      } while ((uVar9 & 0x20) != 0);
    }
    *(uint *)(lVar10 + 0x44) = uVar9 | 0x20;
    mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
    local_80 = 0x16;
    if (param_2 == 0xc49c5807) {
      local_80 = FUN_ffffffff80a3dc00(param_1,param_3);
    }
    mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
    *(byte *)(lVar10 + 0x44) = *(byte *)(lVar10 + 0x44) & 0xdf;
    if (*(int *)(lVar10 + 0x100) != 0) {
      cv_broadcastpri(lVar10 + 0xf8,0);
    }
    mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
joined_r0xffffffff80a3d0da:
    if (bVar5) goto LAB_ffffffff80a3c00b;
    goto LAB_ffffffff80a3bfed;
  }
  if (cVar6 == 'M') {
    if (param_2 == 0x40044d76) {
      *param_3 = 0x40000;
      local_80 = 0;
      goto joined_r0xffffffff80a3d0da;
    }
    lVar17 = *(long *)(*(long *)(param_1 + 0xa8) + 0x10);
    uVar7 = snd_unit2u(*(undefined4 *)(param_1 + 0x58));
    lVar11 = devclass_get_softc(uVar2,uVar7);
    uVar2 = DAT_ffffffff83c6e8f0;
    if (((lVar11 == 0) || (*(long *)(lVar11 + 0xa0) == 0)) ||
       ((*(uint *)(lVar11 + 0x44) & 0x88) != 0x80)) {
LAB_ffffffff80a3cff0:
      if (*(long *)(lVar10 + 0xa8) == 0) {
        local_80 = 9;
      }
      else {
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar9 = *(uint *)(lVar10 + 0x44);
        if ((uVar9 & 0x20) != 0) {
          do {
            _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
            uVar9 = *(uint *)(lVar10 + 0x44);
          } while ((uVar9 & 0x20) != 0);
        }
        *(uint *)(lVar10 + 0x44) = uVar9 | 0x20;
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar9 = FUN_ffffffff80c400f0
                          (*(undefined8 *)(lVar10 + 0xa8),param_2,param_3,0xffffffff,param_5,0);
        local_80 = (ulong)uVar9;
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        *(byte *)(lVar10 + 0x44) = *(byte *)(lVar10 + 0x44) & 0xdf;
        if (*(int *)(lVar10 + 0x100) != 0) {
          cv_broadcastpri(lVar10 + 0xf8,0);
        }
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
      }
      goto joined_r0xffffffff80a3d0da;
    }
    uVar7 = snd_unit2u(*(undefined4 *)(param_1 + 0x58));
    lVar11 = devclass_get_device(uVar2,uVar7);
    if ((lVar11 != 0) && (uVar12 = pcm_getflags(lVar11), (uVar12 & 0x200) == 0))
    goto LAB_ffffffff80a3cff0;
    plVar13 = *(long **)(param_1 + 0xa8);
    lVar11 = *plVar13;
    lVar14 = plVar13[1];
    uVar9 = (uint)param_2;
    if ((lVar17 == 0) && (lVar17 = plVar13[2], plVar13[2] == 0)) {
      lVar17 = lVar11;
      if (((uVar9 & 0xff) != 0xb || lVar11 == 0) && (lVar17 = 0, (uVar9 & 0xff) == 4)) {
        lVar17 = lVar14;
      }
    }
    iVar8 = snd_unit2d(*(undefined4 *)(param_1 + 0x58));
    uVar2 = DAT_ffffffff83c6e8f0;
    if ((lVar17 == 0) && (iVar8 - 0xbU < 4)) {
      uVar7 = snd_unit2u(*(undefined4 *)(param_1 + 0x58));
      plVar13 = (long *)devclass_get_softc(uVar2,uVar7);
      local_80 = 0x16;
      if (plVar13 != (long *)0x0) {
        if ((plVar13[0x14] != 0) && ((*(uint *)((long)plVar13 + 0x44) & 0x88) == 0x80)) {
          lVar17 = *(long *)(*(long *)(param_1 + 0xa8) + 0x10);
          if (lVar17 != 0) {
            bVar1 = *(byte *)(lVar17 + 0x2c);
joined_r0xffffffff80a3c1cf:
            if ((bVar1 & 0x20) != 0) goto LAB_ffffffff80a3cfb6;
            goto LAB_ffffffff80a3cff0;
          }
          mtx_lock_flags(plVar13[0x14] + 0x18,0,0,0);
          while ((*(uint *)((long)plVar13 + 0x44) & 0x20) != 0) {
            _cv_wait(plVar13 + 0x1f);
          }
          uVar16 = *(uint *)((long)plVar13 + 0x44) | 0x20;
          plVar19 = plVar13 + 0x14;
          *(uint *)((long)plVar13 + 0x44) = uVar16;
          lVar17 = *plVar13;
          if (lVar17 != 0) {
            iVar8 = *(int *)(param_1 + 0x58);
            do {
              mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0);
              if (*(int *)(lVar17 + 0x80) == iVar8) {
                maybe_pcm_chnref(lVar17,1);
                *(long *)(*(long *)(param_1 + 0xa8) + 0x10) = lVar17;
                mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0);
                *(byte *)((long)plVar13 + 0x44) = *(byte *)((long)plVar13 + 0x44) & 0xdf;
                if ((int)plVar13[0x20] != 0) {
                  cv_broadcastpri(plVar13 + 0x1f,0);
                }
                mtx_unlock_flags(*plVar19 + 0x18,0,0);
                bVar1 = *(byte *)(lVar17 + 0x2c);
                goto joined_r0xffffffff80a3c1cf;
              }
              mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0);
              lVar17 = *(long *)(lVar17 + 0x120);
            } while (lVar17 != 0);
            uVar16 = *(uint *)((long)plVar13 + 0x44);
          }
          local_80 = 0x16;
          *(uint *)((long)plVar13 + 0x44) = uVar16 & 0xffffffdf;
          if ((int)plVar13[0x20] != 0) {
            cv_broadcastpri(plVar13 + 0x1f,0);
          }
          goto LAB_ffffffff80a3d5b1;
        }
      }
    }
    else {
      if (lVar17 == 0) {
        bVar20 = true;
        lVar17 = 0;
LAB_ffffffff80a3d4d2:
        local_80 = 0x16;
        if (!(lVar11 == 0 && lVar14 == 0)) {
          uVar9 = (uVar9 & 0xff) - 0xfb;
          if (uVar9 < 5) {
            local_80 = 0;
            if ((0xbU >> (uVar9 & 0x1f) & 1) == 0) {
              if ((param_2 & 0xffffffffffffff00) == 0x40044d00) {
                *param_3 = 0;
LAB_ffffffff80a3d597:
                local_80 = 0;
              }
            }
            else if ((param_2 & 0xffffffffffffff00) == 0x40044d00) {
              uVar9 = (uint)(lVar11 != 0) << 0xb;
              *param_3 = uVar9;
              if (lVar14 != 0) {
                *param_3 = uVar9 | 0x10;
                goto LAB_ffffffff80a3d597;
              }
            }
          }
        }
        if (bVar20) goto switchD_ffffffff80a3c246_caseD_c0045003;
      }
      else {
LAB_ffffffff80a3cfb6:
        mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0);
        if ((*(byte *)(lVar17 + 0x2c) & 0x20) == 0) {
          mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          goto LAB_ffffffff80a3cff0;
        }
        iVar8 = *(int *)(lVar17 + 0x38);
        if (iVar8 == 1) {
          lVar14 = lVar17;
        }
        else {
          lVar11 = lVar17;
        }
        if ((char)param_2 == '\v') {
          if (iVar8 != -1) goto LAB_ffffffff80a3d4d0;
LAB_ffffffff80a3d539:
          local_80 = 0;
          if ((param_2 & 0xffffffffffffff00) == 0x40044d00) {
            uVar9 = *(uint *)(lVar17 + 0x23c);
            *param_3 = uVar9;
            *param_3 = *(int *)(lVar17 + 0x240) << 8 | uVar9;
          }
          else if ((param_2 & 0xffffffffffffff00) == 0xc0044d00) {
            uVar9 = *param_3 >> 8 & 0x7f;
            uVar16 = *param_3 & 0x7f;
            FUN_ffffffff80b32fb0(lVar17,1,uVar16,uVar9,(byte)((char)uVar16 + (char)uVar9) >> 1);
          }
        }
        else {
          if ((uVar9 & 0xff) != 4) {
LAB_ffffffff80a3d4d0:
            bVar20 = false;
            goto LAB_ffffffff80a3d4d2;
          }
          local_80 = 0x16;
          if (iVar8 == 1) goto LAB_ffffffff80a3d539;
        }
      }
      plVar19 = (long *)(lVar17 + 0xb8);
LAB_ffffffff80a3d5b1:
      mtx_unlock_flags(*plVar19 + 0x18,0,0,0);
    }
    goto switchD_ffffffff80a3c246_caseD_c0045003;
  }
  FUN_ffffffff80a3e8e0(param_1,&local_40,&local_48,0);
  if (local_48 == 0) {
LAB_ffffffff80a3c052:
    lVar17 = 0;
  }
  else {
    lVar17 = local_48;
    if ((*(byte *)(local_48 + 0x29) & 4) != 0) {
      local_48 = 0;
      goto LAB_ffffffff80a3c052;
    }
  }
  if (local_40 == 0) {
LAB_ffffffff80a3c1e2:
    if (lVar17 == 0) {
      local_80 = 0x16;
      goto joined_r0xffffffff80a3d0da;
    }
    bVar4 = true;
    bVar20 = false;
    lVar11 = 0;
  }
  else {
    if ((*(byte *)(local_40 + 0x29) & 4) != 0) {
      local_40 = 0;
      goto LAB_ffffffff80a3c1e2;
    }
    bVar20 = lVar17 == 0;
    bVar4 = false;
    lVar11 = local_40;
  }
  local_80 = 0x16;
  if (0x8004505f < (long)param_2) {
    if ((long)param_2 < 0xc0045002) {
      if (param_2 == 0x80045060) {
        local_80 = 0;
        if (!bVar20) {
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b33d00(lVar17,*param_3);
          local_80 = (ulong)uVar9;
          mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        }
        if (!bVar4) {
          mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b33d00(lVar11,*param_3);
          goto LAB_ffffffff80a3cedd;
        }
      }
      else if (param_2 == 0x80085062) {
        uVar12 = 0;
        if (!bVar20) {
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b33bc0(lVar17,*param_3,param_3[1]);
          uVar12 = (ulong)uVar9;
          mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        }
        if (!bVar4) {
          mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b33bc0(lVar11,*param_3,param_3[1]);
          uVar12 = (ulong)uVar9;
          mtx_unlock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
        }
        local_80 = 0x13;
        if ((*(byte *)(lVar10 + 0x44) & 0x10) == 0) {
          local_80 = uVar12;
        }
      }
      else if (param_2 == 0x8044505e) {
        local_80 = 0;
        if (!bVar20) {
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b33d90(lVar17,*param_3,param_3 + 1);
          local_80 = (ulong)uVar9;
          mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        }
        if (!bVar4) {
          mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b33d90(lVar11,*param_3,param_3 + 1);
          goto LAB_ffffffff80a3cedd;
        }
      }
    }
    else if ((long)param_2 < 0xc0085063) {
      switch(param_2) {
      case 0xc0045002:
        uVar16 = 0;
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar9 = *(uint *)(lVar10 + 0x44);
        if ((uVar9 & 0x20) != 0) {
          do {
            _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
            uVar9 = *(uint *)(lVar10 + 0x44);
          } while ((uVar9 & 0x20) != 0);
        }
        *(uint *)(lVar10 + 0x44) = uVar9 | 0x20;
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        local_80 = 0;
        if (!bVar20) {
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b32780(lVar17,*param_3);
          uVar16 = *(uint *)(lVar17 + 0x20);
          local_80 = (ulong)uVar9;
          mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        }
        if ((lVar11 != 0) && ((int)local_80 == 0)) {
          mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b32780(lVar11,*param_3);
          local_80 = (ulong)uVar9;
          if (uVar16 == 0) {
            uVar16 = *(uint *)(lVar11 + 0x20);
          }
          mtx_unlock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
        }
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        *(byte *)(lVar10 + 0x44) = *(byte *)(lVar10 + 0x44) & 0xdf;
        if (*(int *)(lVar10 + 0x100) != 0) {
          cv_broadcastpri(lVar10 + 0xf8,0);
        }
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        *param_3 = uVar16;
        break;
      case 0xc0045004:
        goto switchD_ffffffff80a3c246_caseD_c0045004;
      case 0xc0045005:
        if (*param_3 == 0) {
          if (bVar20) {
            lVar17 = lVar11;
          }
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          uVar9 = *(uint *)(lVar17 + 0x24) & 0xf00fffff;
LAB_ffffffff80a3d311:
          *param_3 = uVar9;
          goto LAB_ffffffff80a3c793;
        }
        uVar16 = 0;
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar9 = *(uint *)(lVar10 + 0x44);
        if ((uVar9 & 0x20) != 0) {
          do {
            _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
            uVar9 = *(uint *)(lVar10 + 0x44);
          } while ((uVar9 & 0x20) != 0);
        }
        *(uint *)(lVar10 + 0x44) = uVar9 | 0x20;
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        local_80 = 0;
        if (!bVar20) {
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b32740
                            (lVar17,*(uint *)(lVar17 + 0x24) & 0xff00000 | *param_3 & 0xf00fffff);
          uVar16 = *(uint *)(lVar17 + 0x24);
          local_80 = (ulong)uVar9;
          mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        }
        if ((lVar11 != 0) && ((int)local_80 == 0)) {
          mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
          uVar9 = FUN_ffffffff80b32740
                            (lVar11,*(uint *)(lVar11 + 0x24) & 0xff00000 | *param_3 & 0xf00fffff);
          local_80 = (ulong)uVar9;
          if (uVar16 == 0) {
            uVar16 = *(uint *)(lVar11 + 0x24);
          }
          mtx_unlock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
        }
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        *(byte *)(lVar10 + 0x44) = *(byte *)(lVar10 + 0x44) & 0xdf;
        if (*(int *)(lVar10 + 0x100) != 0) {
          cv_broadcastpri(lVar10 + 0xf8,0);
        }
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        *param_3 = uVar16 & 0xf00fffff;
        break;
      case 0xc0045006:
        uVar9 = *param_3;
        if ((int)uVar9 < 0) {
          *param_3 = 0;
        }
        else {
          if (uVar9 == 0) {
            if (bVar20) {
              lVar17 = lVar11;
            }
            mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
            uVar9 = *(uint *)(lVar17 + 0x24) >> 0x14 & 0x1f;
            goto LAB_ffffffff80a3d311;
          }
          if (8 < uVar9) {
            uVar9 = 8;
            *param_3 = 8;
          }
          lVar14 = FUN_ffffffff80c2e0c0(uVar9);
          if (lVar14 == 0) {
            uVar9 = 0;
          }
          else {
            uVar9 = (*(byte *)(lVar14 + 5) & 7) << 0x19;
          }
          uVar15 = 0;
          mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
          uVar16 = *(uint *)(lVar10 + 0x44);
          if ((uVar16 & 0x20) != 0) {
            do {
              _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
              uVar16 = *(uint *)(lVar10 + 0x44);
            } while ((uVar16 & 0x20) != 0);
          }
          *(uint *)(lVar10 + 0x44) = uVar16 | 0x20;
          mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
          local_80 = 0;
          if (!bVar20) {
            mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
            uVar16 = FUN_ffffffff80b32740
                               (lVar17,(*param_3 & 0x1f) << 0x14 |
                                       *(uint *)(lVar17 + 0x24) & 0xf00fffff | uVar9);
            local_80 = (ulong)uVar16;
            uVar15 = *(uint *)(lVar17 + 0x24) >> 0x14 & 0x1f;
            mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          }
          if ((lVar11 != 0) && ((int)local_80 == 0)) {
            mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
            uVar9 = FUN_ffffffff80b32740
                              (lVar11,(*param_3 & 0x1f) << 0x14 |
                                      *(uint *)(lVar11 + 0x24) & 0xf00fffff | uVar9);
            local_80 = (ulong)uVar9;
            if (uVar15 == 0) {
              uVar15 = *(uint *)(lVar11 + 0x24) >> 0x14 & 0x1f;
            }
            mtx_unlock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
          }
          mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
          *(byte *)(lVar10 + 0x44) = *(byte *)(lVar10 + 0x44) & 0xdf;
          if (*(int *)(lVar10 + 0x100) != 0) {
            cv_broadcastpri(lVar10 + 0xf8,0);
          }
          mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
          *param_3 = uVar15;
        }
        break;
      case 0xc004500a:
        local_80 = 0;
        uVar15 = *param_3 & 0xffff;
        uVar16 = *param_3 >> 0x10;
        uVar9 = 4;
        if (4 < uVar15) {
          uVar9 = uVar15;
        }
        uVar15 = 0x10;
        if (uVar9 < 0x10) {
          uVar15 = uVar9;
        }
        uVar9 = 0x20000 >> (uVar15 & 0x1f);
        if (uVar16 == 0) {
          uVar16 = uVar9;
        }
        uVar18 = 2;
        if (2 < uVar16) {
          uVar18 = uVar16;
        }
        if (0x20000 < uVar18 << (uVar15 & 0x1f)) {
          uVar18 = uVar9;
        }
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar9 = *(uint *)(lVar10 + 0x44);
        if ((uVar9 & 0x20) != 0) {
          do {
            _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
            uVar9 = *(uint *)(lVar10 + 0x44);
          } while ((uVar9 & 0x20) != 0);
        }
        *(uint *)(lVar10 + 0x44) = uVar9 | 0x20;
        uVar15 = 1 << (uVar15 & 0x1f);
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar16 = uVar15;
        uVar9 = uVar18;
        if (!bVar4) {
          mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
          local_80 = FUN_ffffffff80b33ba0(lVar11,uVar18,uVar15);
          uVar9 = sndbuf_getblkcnt(*(undefined8 *)(lVar11 + 0x58));
          uVar16 = sndbuf_getblksz(*(undefined8 *)(lVar11 + 0x58));
          mtx_unlock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
        }
        if ((lVar17 != 0) && ((int)local_80 == 0)) {
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          local_80 = FUN_ffffffff80b33ba0(lVar17,uVar18,uVar15);
          uVar9 = sndbuf_getblkcnt(*(undefined8 *)(lVar17 + 0x58));
          uVar16 = sndbuf_getblksz(*(undefined8 *)(lVar17 + 0x58));
          mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        }
        uVar15 = 0;
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        *(byte *)(lVar10 + 0x44) = *(byte *)(lVar10 + 0x44) & 0xdf;
        if (*(int *)(lVar10 + 0x100) != 0) {
          cv_broadcastpri(lVar10 + 0xf8,0);
        }
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        if (1 < uVar16) {
          uVar15 = 0;
          do {
            uVar15 = uVar15 + 1;
            bVar20 = 3 < uVar16;
            uVar16 = uVar16 >> 1;
          } while (bVar20);
        }
        *param_3 = uVar9 << 0x10 | uVar15;
      }
    }
    else if (param_2 == 0xc0085063) {
      local_80 = 0;
      if (!bVar20) {
        mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        uVar9 = FUN_ffffffff80b33c60(lVar17,*param_3,param_3 + 1);
        local_80 = (ulong)uVar9;
        mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
      }
      if (!bVar4) {
        mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
        uVar9 = FUN_ffffffff80b33c60(lVar11,*param_3,param_3 + 1);
LAB_ffffffff80a3cedd:
        lVar10 = *(long *)(lVar11 + 0xb8);
        local_80 = (ulong)uVar9;
        goto LAB_ffffffff80a3cee6;
      }
    }
    else if (param_2 == 0xc044505d) {
      local_80 = 0;
      if (!bVar20) {
        mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        uVar9 = FUN_ffffffff80b33e30(lVar17,*param_3,param_3 + 1);
        local_80 = (ulong)uVar9;
        mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
      }
      if (!bVar4) {
        mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
        uVar9 = FUN_ffffffff80b33e30(lVar11,*param_3,param_3 + 1);
        goto LAB_ffffffff80a3cedd;
      }
    }
    else if (param_2 == 0xc048501c) {
      mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
      uVar9 = *(uint *)(lVar10 + 0x44);
      if ((uVar9 & 0x20) != 0) {
        do {
          _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
          uVar9 = *(uint *)(lVar10 + 0x44);
        } while ((uVar9 & 0x20) != 0);
      }
      *(uint *)(lVar10 + 0x44) = uVar9 | 0x20;
      mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
      uVar9 = FUN_ffffffff80a3ec20(lVar17,lVar11,param_3);
      goto LAB_ffffffff80a3c649;
    }
    goto switchD_ffffffff80a3c246_caseD_c0045003;
  }
  if (0x4010500b < (long)param_2) {
    if ((long)param_2 < 0x80045010) {
      if (param_2 == 0x4010500c) {
        if (!bVar20) {
          uVar2 = *(undefined8 *)(lVar17 + 0x58);
          mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
          uVar9 = maybe_sndbuf_getfree(uVar2);
          param_3[3] = uVar9;
          uVar16 = sndbuf_getblksz(uVar2);
          *param_3 = uVar9 / uVar16;
          uVar9 = sndbuf_getblkcnt(uVar2);
          param_3[1] = uVar9;
          uVar9 = sndbuf_getblksz(uVar2);
          param_3[2] = uVar9;
          lVar17 = *(long *)(lVar17 + 0xb8);
          goto LAB_ffffffff80a3cccd;
        }
      }
      else if ((param_2 == 0x4010500d) && (!bVar4)) {
        uVar2 = *(undefined8 *)(lVar11 + 0x58);
        mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
        uVar9 = maybe_sndbuf_getready(uVar2);
        param_3[3] = uVar9;
        uVar16 = sndbuf_getblksz(uVar2);
        *param_3 = uVar9 / uVar16;
        uVar9 = sndbuf_getblkcnt(uVar2);
        param_3[1] = uVar9;
        uVar9 = sndbuf_getblksz(uVar2);
        param_3[2] = uVar9;
        lVar17 = *(long *)(lVar11 + 0xb8);
LAB_ffffffff80a3cccd:
        mtx_unlock_flags(lVar17 + 0x18,0,0,0);
        local_80 = (ulong)((*(int *)(lVar10 + 0x44) << 0x1b) >> 0x1f & 0x13);
      }
      goto switchD_ffffffff80a3c246_caseD_c0045003;
    }
    if (param_2 != 0x80045010) {
      if (param_2 == 0x8004501e) {
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar9 = *(uint *)(lVar10 + 0x44);
        if ((uVar9 & 0x20) != 0) {
          do {
            _cv_wait(lVar10 + 0xf8,*(undefined8 *)(lVar10 + 0xa0));
            uVar9 = *(uint *)(lVar10 + 0x44);
          } while ((uVar9 & 0x20) != 0);
        }
        *(uint *)(lVar10 + 0x44) = uVar9 | 0x20;
        mtx_unlock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        uVar9 = ref_dsp_clone(lVar17,lVar11,*param_3);
LAB_ffffffff80a3c649:
        local_80 = (ulong)uVar9;
        mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
        *(byte *)(lVar10 + 0x44) = *(byte *)(lVar10 + 0x44) & 0xdf;
        if (*(int *)(lVar10 + 0x100) != 0) {
          cv_broadcastpri(lVar10 + 0xf8,0);
        }
        lVar10 = *(long *)(lVar10 + 0xa0);
        goto LAB_ffffffff80a3cee6;
      }
      goto switchD_ffffffff80a3c246_caseD_c0045003;
    }
    if (!bVar4) {
      mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
      *(byte *)(lVar11 + 0x28) = *(byte *)(lVar11 + 0x28) & 0xef;
      if ((*param_3 & 1) == 0) {
        maybe_sndbuf_getfmt_b318a0();
        FUN_ffffffff80b31720(lVar11);
        *(byte *)(lVar11 + 0x28) = *(byte *)(lVar11 + 0x28) | 0x10;
      }
      else {
        FUN_ffffffff80b30f50(lVar11,1);
      }
      mtx_unlock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
    }
    if (bVar20) goto LAB_ffffffff80a3d174;
    mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
    *(byte *)(lVar17 + 0x28) = *(byte *)(lVar17 + 0x28) & 0xef;
    if ((*param_3 & 2) == 0) {
      maybe_sndbuf_getfmt_b318a0(lVar17);
      FUN_ffffffff80b31720(lVar17);
      *(byte *)(lVar17 + 0x28) = *(byte *)(lVar17 + 0x28) | 0x10;
    }
    else {
      FUN_ffffffff80b30f50(lVar17,1);
    }
LAB_ffffffff80a3c793:
    lVar10 = *(long *)(lVar17 + 0xb8);
LAB_ffffffff80a3d165:
    mtx_unlock_flags(lVar10 + 0x18,0,0,0);
LAB_ffffffff80a3d174:
    local_80 = 0;
    goto switchD_ffffffff80a3c246_caseD_c0045003;
  }
  switch(param_2) {
  case 0x40045002:
    if (bVar20) {
      lVar17 = lVar11;
    }
    if (lVar17 != 0) {
      mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
      uVar9 = *(uint *)(lVar17 + 0x20);
LAB_ffffffff80a3c78d:
      *param_3 = uVar9;
      goto LAB_ffffffff80a3c793;
    }
    break;
  case 0x40045003:
  case 0x40045007:
  case 0x40045008:
  case 0x40045009:
  case 0x4004500a:
  case 0x4004500b:
  case 0x4004500c:
  case 0x4004500d:
  case 0x4004500e:
    goto switchD_ffffffff80a3c246_caseD_c0045003;
  case 0x40045004:
switchD_ffffffff80a3c246_caseD_c0045004:
    if (bVar20) {
      lVar17 = lVar11;
    }
    if (lVar17 != 0) {
      mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
      uVar9 = sndbuf_getblksz(*(undefined8 *)(lVar17 + 0x58));
      goto LAB_ffffffff80a3c78d;
    }
    break;
  case 0x40045005:
    if (bVar20) {
      lVar17 = lVar11;
    }
    if (lVar17 == 0) break;
    local_80 = 0;
    mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
    uVar9 = *(uint *)(lVar17 + 0x24);
    uVar16 = 8;
    if (((((uVar9 & 0x4b) == 0) && (uVar16 = 0x10, (uVar9 & 0x1b0) == 0)) &&
        (uVar16 = 0x18, (uVar9 & 0xf0000) == 0)) && (uVar16 = 0x20, (uVar9 & 0xf000) == 0)) {
      lVar10 = *(long *)(lVar17 + 0xb8);
      local_80 = 0x16;
    }
    else {
      *param_3 = uVar16;
      lVar10 = *(long *)(lVar17 + 0xb8);
    }
LAB_ffffffff80a3cee6:
    mtx_unlock_flags(lVar10 + 0x18,0,0,0);
    goto switchD_ffffffff80a3c246_caseD_c0045003;
  case 0x40045006:
    if (bVar20) {
      lVar17 = lVar11;
    }
    if (lVar17 != 0) {
      mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
      uVar9 = *(uint *)(lVar17 + 0x24) >> 0x14 & 0x1f;
      goto LAB_ffffffff80a3c78d;
    }
    break;
  case 0x4004500f:
    mtx_lock_flags(*(long *)(lVar10 + 0xa0) + 0x18,0,0,0);
    *param_3 = 0x3200;
    if (lVar17 == 0 || lVar11 == 0) {
      if (!bVar4) goto LAB_ffffffff80a3d116;
      if (!bVar20) {
        mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
        goto LAB_ffffffff80a3d139;
      }
    }
    else {
      uVar12 = FUN_ffffffff80a3e0b0(param_1);
      if ((uVar12 & 1) == 0) {
        *(byte *)((long)param_3 + 1) = *(byte *)((long)param_3 + 1) | 1;
      }
LAB_ffffffff80a3d116:
      mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
      lVar17 = lVar11;
LAB_ffffffff80a3d139:
      lVar11 = chn_getcaps(lVar17);
      if (*(byte *)(lVar11 + 0x10) != 0) {
        *param_3 = *param_3 | (uint)*(byte *)(lVar11 + 0x10);
      }
      mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
    }
    lVar10 = *(long *)(lVar10 + 0xa0);
    goto LAB_ffffffff80a3d165;
  default:
    if (param_2 != 0x20005000) goto switchD_ffffffff80a3c246_caseD_c0045003;
    if (!bVar20) {
      mtx_lock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
      maybe_sndbuf_getfmt_b318a0(lVar17);
      FUN_ffffffff80b31720(lVar17);
      mtx_unlock_flags(*(long *)(lVar17 + 0xb8) + 0x18,0,0,0);
    }
    if (!bVar4) {
      mtx_lock_flags(*(long *)(lVar11 + 0xb8) + 0x18,0,0,0);
      maybe_sndbuf_getfmt_b318a0(lVar11);
      FUN_ffffffff80b31720(lVar11);
      lVar10 = *(long *)(lVar11 + 0xb8);
      goto LAB_ffffffff80a3d165;
    }
    goto LAB_ffffffff80a3d174;
  }
  *param_3 = 0;
switchD_ffffffff80a3c246_caseD_c0045003:
  if (!bVar5) {
LAB_ffffffff80a3bfed:
    mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
  }
LAB_ffffffff80a3c00b:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return local_80;
}

