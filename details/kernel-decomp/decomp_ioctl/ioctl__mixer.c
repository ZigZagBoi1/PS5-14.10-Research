// ioctl__mixer @ ffffffff80c40b50  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: mixer_clone (C:lone-identifier) */

undefined4 ioctl__mixer(long param_1,ulong param_2,uint *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  bool bVar2;
  undefined4 uVar3;
  long lVar4;
  long lVar5;
  uint uVar6;
  uint uVar7;
  long lVar8;
  ulong *in_GS_OFFSET;
  bool bVar9;
  bool bVar10;
  long local_48;
  long local_38;
  
  if (param_1 == 0) {
    return 9;
  }
  if (*(long *)(param_1 + 0xa8) == 0) {
    return 9;
  }
  lVar4 = device_get_softc(*(undefined8 *)(*(long *)(param_1 + 0xa8) + 0x28));
  if (lVar4 == 0) {
    return 9;
  }
  lVar8 = *(long *)(lVar4 + 0xa0);
  if (lVar8 == 0) {
    return 9;
  }
  if ((*(uint *)(lVar4 + 0x44) & 0x88) != 0x80) {
    return 9;
  }
  bVar2 = true;
  if (((*(uint *)(lVar4 + 0x44) & 0x40) == 0) &&
     ((DAT_ffffffff83778910 & 0xfffffffffffffff8) != *in_GS_OFFSET)) {
    bVar2 = false;
    mtx_lock_flags(&DAT_ffffffff83778910,0,0,0);
    lVar8 = *(long *)(lVar4 + 0xa0);
  }
  mtx_lock_flags(lVar8 + 0x18,0,0,0);
  uVar6 = *(uint *)(lVar4 + 0x44);
  if ((uVar6 & 0x20) != 0) {
    do {
      _cv_wait(lVar4 + 0xf8,*(undefined8 *)(lVar4 + 0xa0));
      uVar6 = *(uint *)(lVar4 + 0x44);
    } while ((uVar6 & 0x20) != 0);
  }
  *(uint *)(lVar4 + 0x44) = uVar6 | 0x20;
  mtx_unlock_flags(*(long *)(lVar4 + 0xa0) + 0x18,0,0,0);
  if ((((DAT_ffffffff827a8988 != 0) && (param_5 != 0)) && ((*(uint *)(lVar4 + 0x44) & 0x200) != 0))
     && (*(long *)(param_5 + 8) != 0)) {
    lVar8 = *(long *)(param_1 + 0xa8);
    lVar5 = device_get_softc(*(undefined8 *)(lVar8 + 0x28),param_2);
    uVar6 = (uint)param_2 & 0xff;
    if (((uVar6 - 0xfb < 4) && (uVar6 - 0xfb != 2)) || ((uVar6 == 0xb || (uVar6 == 4)))) {
      lVar5 = *(long *)(lVar5 + 0x10);
      if (lVar5 == 0) {
        bVar10 = true;
        bVar9 = true;
      }
      else {
        local_38 = 0;
        local_48 = 0;
        iVar1 = *(int *)(*(long *)(param_5 + 8) + 0xbc);
        do {
          mtx_lock_flags(*(long *)(lVar5 + 0xb8) + 0x18,0,0,0);
          if ((*(int *)(lVar5 + 8) == iVar1) && ((*(byte *)(lVar5 + 0x2c) & 0x20) != 0)) {
            if ((local_38 == 0) && (*(int *)(lVar5 + 0x38) == -1)) {
              local_38 = lVar5;
              if (uVar6 == 0xb) {
LAB_ffffffff80c40f0b:
                if ((param_2 & 0xffffffffffffff00) == 0x40044d00) {
                  uVar6 = *(uint *)(lVar5 + 0x23c);
                  *param_3 = uVar6;
                  *param_3 = *(int *)(lVar5 + 0x240) << 8 | uVar6;
                }
                else if ((param_2 & 0xffffffffffffff00) == 0xc0044d00) {
                  uVar6 = *param_3 >> 8 & 0x7f;
                  uVar7 = *param_3 & 0x7f;
                  FUN_ffffffff80b32fb0(lVar5,1,uVar7,uVar6,(byte)((char)uVar7 + (char)uVar6) >> 1);
                }
                uVar3 = 0;
                mtx_unlock_flags(*(long *)(lVar5 + 0xb8) + 0x18,0,0,0);
                goto LAB_ffffffff80c40e97;
              }
            }
            else if (local_48 == 0) {
              local_48 = 0;
              if (*(int *)(lVar5 + 0x38) == 1) {
                local_48 = lVar5;
              }
              if ((uVar6 == 4) && (*(int *)(lVar5 + 0x38) == 1)) goto LAB_ffffffff80c40f0b;
            }
            mtx_unlock_flags(*(long *)(lVar5 + 0xb8) + 0x18,0,0);
            if ((local_38 != 0) && (local_48 != 0)) {
              bVar9 = false;
              bVar10 = false;
              goto LAB_ffffffff80c40df9;
            }
          }
          else {
            mtx_unlock_flags(*(long *)(lVar5 + 0xb8) + 0x18,0,0);
          }
          lVar5 = *(long *)(lVar5 + 0x130);
        } while (lVar5 != 0);
        bVar9 = local_38 == 0;
        bVar10 = local_48 == 0;
      }
      if ((!bVar9) || (!bVar10)) {
LAB_ffffffff80c40df9:
        if (((param_2 & 0xffffffffffffff00) == 0x40044d00) &&
           (((uint)param_2 & 0xfd) == 0xfc || uVar6 == 0xfb)) {
          uVar3 = 0;
          mtx_lock_flags(*(long *)(lVar8 + 0x150) + 0x18,0,0,0);
          *param_3 = *(uint *)(lVar8 + 0x34);
          mtx_unlock_flags(*(long *)(lVar8 + 0x150) + 0x18,0,0,0);
          if (!bVar9) {
            *(byte *)((long)param_3 + 1) = *(byte *)((long)param_3 + 1) | 8;
          }
          if (!bVar10) {
            *(byte *)param_3 = (byte)*param_3 | 0x10;
          }
          goto LAB_ffffffff80c40e97;
        }
      }
    }
  }
  uVar3 = FUN_ffffffff80c400f0(param_1,param_2,param_3);
LAB_ffffffff80c40e97:
  mtx_lock_flags(*(long *)(lVar4 + 0xa0) + 0x18,0,0,0);
  *(byte *)(lVar4 + 0x44) = *(byte *)(lVar4 + 0x44) & 0xdf;
  if (*(int *)(lVar4 + 0x100) != 0) {
    cv_broadcastpri(lVar4 + 0xf8,0);
  }
  mtx_unlock_flags(*(long *)(lVar4 + 0xa0) + 0x18,0,0,0);
  if (!bVar2) {
    mtx_unlock_flags(&DAT_ffffffff83778910,0,0,0);
  }
  return uVar3;
}

