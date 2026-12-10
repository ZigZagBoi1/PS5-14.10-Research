// mmap_core_ce1a40 @ ffffffff80ce1a40  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
mmap_core_ce1a40(long param_1,ulong *param_2,long param_3,ushort param_4,ushort param_5,
                ulong param_6,ulong param_7,long param_8,ulong param_9,int param_10,long param_11)

{
  long lVar1;
  char cVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  ulong uVar10;
  undefined8 uVar11;
  long *in_GS_OFFSET;
  bool bVar12;
  
  uVar10 = param_6 & 0xffffffff;
  if (param_1 == *(long *)(*(long *)(param_11 + 8) + 0x200)) {
    mtx_lock_flags(*(long *)(param_11 + 8) + 0x148,0,0,0);
    lVar1 = *(long *)(param_1 + 0x1b8);
    uVar5 = FUN_ffffffff806ab3e0(*(undefined8 *)(param_11 + 8),10);
    if ((uVar5 < (ulong)(lVar1 + param_3)) ||
       (((DAT_ffffffff83e37280 == 0 && ((*(byte *)(param_1 + 0x1ca) & 1) != 0)) &&
        (lVar1 = *(long *)(*(long *)(param_1 + 0x1d8) + 0x58),
        uVar5 = FUN_ffffffff806ab3e0(*(undefined8 *)(param_11 + 8),6),
        uVar5 < (ulong)(lVar1 * 0x4000 + param_3))))) {
      mtx_unlock_flags(*(long *)(param_11 + 8) + 0x148,0,0,0);
      return 0xc;
    }
    mtx_unlock_flags(*(long *)(param_11 + 8) + 0x148,0,0,0);
    if ((*param_2 == 0) && ((*(byte *)(*(long *)(*in_GS_OFFSET + 8) + 0x464) & 2) != 0)) {
      *param_2 = 0xfc0000000;
    }
  }
  uVar9 = (uint)param_6;
  if ((param_6 & 0x1000) == 0) {
    bVar12 = false;
  }
  else {
    cVar2 = FUN_ffffffff8081fc70(10);
    if (cVar2 == '\0') {
      bVar12 = false;
    }
    else if (*(int *)(*(long *)(param_11 + 8) + 0x5c0) == 0) {
      bVar12 = true;
    }
    else {
      iVar3 = FUN_ffffffff808116e0(*(undefined8 *)(param_11 + 0x140));
      bVar12 = iVar3 != 0;
    }
  }
  if ((param_9 & 0x3fff) != 0) {
    return 0x16;
  }
  if ((param_6 & 0x10) == 0) {
    *param_2 = *param_2 + 0x3fff & 0xffffffffffffc000;
  }
  else if ((*param_2 & 0x3fff) != 0) {
    return 0x16;
  }
  if ((param_6 & 0x1000) == 0) {
    uVar7 = (uint)((param_6 & 0x40000) == 0) * 8 + 8;
  }
  else {
    uVar7 = 0;
    if (param_8 != 0 || param_9 != 0) {
      return 0x16;
    }
  }
  uVar4 = uVar7 | 2;
  if ((param_6 & 0x1001) != 0) {
    uVar4 = uVar7;
  }
  uVar8 = uVar9 & 1 | (uint)(param_6 >> 6) & 0x20 | (uint)(param_6 >> 9) & 0x100;
  uVar7 = uVar4 + 0x400 + uVar8;
  if (param_10 == 0) {
    uVar7 = uVar8 | uVar4;
  }
  if ((param_6 & 0x400) == 0) {
LAB_ffffffff80ce1c8b:
    if (((short)uVar10 < 0 & bVar12) == 1) {
      uVar4 = uVar7 | 0x200000;
      if ((*(ushort *)(*(long *)(param_11 + 8) + 0x4e0) & 0xf00) != 0x100) {
        uVar4 = uVar7;
      }
      uVar7 = uVar4;
    }
    if (((byte)(uVar9 >> 0x13) & 1 & bVar12) == 1) {
      uVar4 = uVar7 | 0x200000;
      if ((*(ushort *)(*(long *)(param_11 + 8) + 0x4e0) & 0xf) != 1) {
        uVar4 = uVar7;
      }
      uVar7 = uVar4;
    }
    if ((bool)((param_6 & 0x88400) == 0 & bVar12)) {
      uVar6 = *(ushort *)(*(long *)(param_11 + 8) + 0x4e0) >> 0xc;
      if (uVar6 == 4) {
        uVar7 = uVar7 | ((uint)param_7 & 1) << 0x15;
      }
      else if (uVar6 == 3) {
        uVar4 = uVar7 | 0x200000;
        if (1 < param_7) {
          uVar4 = uVar7;
        }
        uVar7 = uVar4;
      }
      else if (uVar6 == 1) {
        uVar7 = uVar7 | 0x200000;
      }
      iVar3 = FUN_ffffffff808116e0(*(undefined8 *)(param_11 + 0x140));
      uVar4 = uVar7 | 0x200000;
      if (iVar3 == 0) {
        uVar4 = uVar7;
      }
      if ((param_7 & 1) == 0) {
        uVar4 = uVar7;
      }
    }
    else {
      uVar4 = uVar7;
    }
  }
  else {
    if (param_8 != 0) {
      return 0x16;
    }
    uVar4 = uVar7 + 0x1000;
    if (bVar12 != false) {
      uVar8 = uVar7 | 0x201000;
      uVar7 = uVar4;
      if ((*(ushort *)(*(long *)(param_11 + 8) + 0x4e0) & 0xf0) == 0x10) {
        uVar7 = uVar8;
      }
      goto LAB_ffffffff80ce1c8b;
    }
  }
  uVar7 = 0x30000;
  if ((param_6 & 0x200000) == 0) {
    uVar7 = uVar9 * 8 & 0x10000;
  }
  uVar4 = (uint)(param_6 >> 4) & 0x40000 | (uint)(param_6 >> 1) & 0x40 | uVar7 | uVar4;
  if ((param_6 & 0x40) == 0) {
    uVar7 = uVar4;
    if (param_8 != 0) goto LAB_ffffffff80ce1e37;
  }
  else {
    if (param_8 == 0) {
      return 0x16;
    }
    if ((*(byte *)(param_8 + 0xa2) & 1) == 0) {
      return 0x16;
    }
    uVar4 = uVar4 | 0x100000;
LAB_ffffffff80ce1e37:
    uVar7 = uVar4 | 0x60000;
    if (*(char *)(param_8 + 0x9d) != '\v') {
      uVar7 = uVar4;
    }
  }
  uVar6 = param_5 & param_4;
  if (uVar6 == param_4) {
LAB_ffffffff80ce1e5c:
    if ((param_6 & 0x10) == 0) {
      if ((param_6 & 0xff000000) == 0) {
        uVar4 = (uVar9 >> 0x14 & 1) * 3 + 1;
      }
      else {
        uVar4 = 3;
        if ((uVar9 & 0xff000000) != 0x1000000) {
          uVar4 = (int)uVar9 >> 0x10 & 0xffffff00;
        }
      }
      iVar3 = FUN_ffffffff804d3570
                        (param_1,param_8,param_9,param_2,param_3,(uVar9 & 0xffffffe0) << 0x1a,uVar4,
                         param_4,param_5,uVar7,uVar10);
    }
    else {
      iVar3 = FUN_ffffffff804d2d00
                        (param_1,param_8,param_9,*param_2,param_3,param_4,param_5,uVar7,uVar10);
    }
    if (iVar3 == 0) {
      if ((param_6 & 0x200100) != 0 || (*(byte *)(param_1 + 0x1ca) & 1) == 0) {
        return 0;
      }
      iVar3 = vm_map_wire(param_1,*param_2,*param_2 + param_3,
                          ((*(byte *)(param_1 + 0x1ca) & 4) >> 2) * 8 + 3);
      if (iVar3 == 0) {
        return 0;
      }
      vm_object_reference(param_8);
      FUN_ffffffff804ce460(param_1,0,0);
      FUN_ffffffff804d13d0(param_1,*param_2,param_3 + *param_2);
      FUN_ffffffff804ce4d0(param_1,0,0);
    }
    uVar11 = 0xc;
    switch(iVar3) {
    case 1:
    case 3:
      break;
    case 2:
      goto switchD_ffffffff80ce1f43_caseD_2;
    default:
      uVar11 = 0x16;
      break;
    case 6:
      if ((*(char *)(*(long *)(*in_GS_OFFSET + 8) + 0xc81) == '\0') &&
         (uVar11 = 0xc, *(uint *)(*(long *)(*in_GS_OFFSET + 8) + 0x5d4) < 0x3500000)) {
        uVar11 = 0x16;
      }
    }
  }
  else {
    param_4 = uVar6;
    if (((uint)(*param_2 >> 0x22) < 0x3f) || (*param_2 + param_3 < 0xfc00000001))
    goto LAB_ffffffff80ce1e5c;
switchD_ffffffff80ce1f43_caseD_2:
    uVar11 = 0xd;
  }
  return uVar11;
}

