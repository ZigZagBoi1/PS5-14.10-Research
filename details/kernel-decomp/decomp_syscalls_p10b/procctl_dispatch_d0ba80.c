// procctl_dispatch_d0ba80 @ ffffffff80d0ba80  (PS5 kernel 14.22, Ghidra decompilation)


int procctl_dispatch_d0ba80(long param_1,long param_2,undefined4 param_3,uint *param_4)

{
  byte *pbVar1;
  undefined8 uVar2;
  code *pcVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  void *__ptr;
  long lVar7;
  long lVar8;
  byte bVar9;
  long *plVar10;
  long lVar11;
  uint uVar12;
  long lVar13;
  ulong *in_GS_OFFSET;
  undefined1 local_a8 [16];
  uint local_98;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  long local_38;
  
  iVar6 = 0x16;
  local_38 = __stack_chk_guard;
  switch(param_3) {
  case 1:
    uVar12 = *param_4;
    if (((uVar12 < 0x40) && (iVar6 = 0x16, (uVar12 & 0xf) - 1 < 2)) &&
       (iVar6 = priv_check(param_1,0x168), iVar6 == 0)) {
      if ((uVar12 & 0x10) != 0) {
        bVar4 = false;
        lVar8 = param_2;
        do {
          bVar9 = 0;
          if ((*(byte *)(lVar8 + 0xb1) & 2) == 0) {
            iVar6 = p_cansched(param_1,lVar8);
            bVar9 = 0;
            if (iVar6 == 0) {
              if ((uVar12 & 1) == 0) {
                bVar9 = 1;
                *(uint *)(lVar8 + 0xb0) = *(uint *)(lVar8 + 0xb0) & 0xffefffff;
                *(byte *)(lVar8 + 0xb4) = *(byte *)(lVar8 + 0xb4) & 0xfe;
              }
              else {
                bVar9 = 1;
                *(uint *)(lVar8 + 0xb0) = *(uint *)(lVar8 + 0xb0) | 0x100000;
                if (0x1f < uVar12) {
                  *(byte *)(lVar8 + 0xb4) = *(byte *)(lVar8 + 0xb4) | 1;
                }
              }
            }
          }
          bVar4 = (bool)(bVar4 | bVar9);
          mtx_unlock_flags(lVar8 + 0x148,0,0,0);
          lVar7 = *(long *)(lVar8 + 0xf8);
          if (lVar7 == 0) {
            while( true ) {
              if (lVar8 == param_2) {
                iVar6 = 0;
                mtx_lock_flags(lVar8 + 0x148,0,0,0);
                if (!bVar4) goto LAB_ffffffff80d0c1fb;
                goto LAB_ffffffff80d0c0be;
              }
              lVar7 = *(long *)(lVar8 + 0xe8);
              if (lVar7 != 0) break;
              lVar8 = *(long *)(lVar8 + 0xe0);
            }
          }
          mtx_lock_flags(lVar7 + 0x148,0,0,0);
          lVar8 = lVar7;
        } while( true );
      }
      if (((*(byte *)(param_2 + 0xb1) & 2) == 0) &&
         (iVar6 = p_cansched(param_1,param_2), iVar6 == 0)) {
        if ((uVar12 & 1) == 0) {
          *(uint *)(param_2 + 0xb0) = *(uint *)(param_2 + 0xb0) & 0xffefffff;
          *(byte *)(param_2 + 0xb4) = *(byte *)(param_2 + 0xb4) & 0xfe;
          goto LAB_ffffffff80d0c0bb;
        }
        iVar6 = 0;
        *(uint *)(param_2 + 0xb0) = *(uint *)(param_2 + 0xb0) | 0x100000;
        if (0x1f < uVar12) {
          *(byte *)(param_2 + 0xb4) = *(byte *)(param_2 + 0xb4) | 1;
        }
      }
      else {
LAB_ffffffff80d0c1fb:
        iVar6 = 1;
      }
    }
    break;
  case 2:
    iVar6 = 1;
    if (param_2 == *(long *)(*in_GS_OFFSET + 8)) {
      iVar6 = 0x10;
      if ((*(uint *)(param_2 + 0x3c8) & 4) == 0) {
        *(uint *)(param_2 + 0x3c8) = *(uint *)(param_2 + 0x3c8) | 4;
        goto LAB_ffffffff80d0c0bb;
      }
    }
    break;
  case 3:
    iVar6 = 1;
    if (param_2 == *(long *)(*in_GS_OFFSET + 8)) {
      if (param_2 == DAT_ffffffff837c8750) goto switchD_ffffffff80d0bac7_default;
      iVar6 = 0x16;
      if ((*(byte *)(param_2 + 0x3c8) & 4) != 0) {
        iVar6 = 0;
        FUN_ffffffff80e12b10(param_2,0);
      }
    }
    break;
  case 4:
    bzero(param_4,0x50);
    if ((*(byte *)(param_2 + 0x3c8) & 4) == 0) {
      param_2 = *(long *)(param_2 + 0x100);
      if (param_2 == DAT_ffffffff837c8750) {
LAB_ffffffff80d0c03c:
        *(byte *)param_4 = (byte)*param_4 | 2;
      }
    }
    else {
      *(byte *)param_4 = (byte)*param_4 | 1;
      if (param_2 == DAT_ffffffff837c8750) goto LAB_ffffffff80d0c03c;
    }
    param_4[3] = *(uint *)(param_2 + 0xbc);
    param_4[1] = 0;
    param_4[2] = 0;
    if (*(long *)(param_2 + 0x108) == 0) {
      param_4[4] = 0xffffffff;
      goto LAB_ffffffff80d0c0bb;
    }
    lVar8 = *(long *)(param_2 + 0x108);
    if (*(long *)(param_2 + 0xf8) != 0) {
      lVar8 = *(long *)(param_2 + 0xf8);
    }
    iVar6 = 0;
    param_4[4] = *(uint *)(lVar8 + 0xbc);
    for (lVar8 = *(long *)(param_2 + 0x108); lVar8 != 0; lVar8 = *(long *)(lVar8 + 0x110)) {
      lVar7 = FUN_ffffffff80e12a90(lVar8);
      if (lVar7 == param_2) {
        param_4[1] = param_4[1] + 1;
      }
      param_4[2] = param_4[2] + 1;
    }
    break;
  case 5:
    lVar8 = param_2 + 0x148;
    uVar12 = 0;
    mtx_unlock_flags(lVar8,0,0,0);
    if ((*(byte *)(param_2 + 0x3c8) & 4) == 0) {
      param_2 = *(long *)(param_2 + 0x100);
    }
    lVar7 = *(long *)(param_2 + 0x108);
    if (lVar7 != 0) {
      uVar12 = 0;
      do {
        lVar7 = *(long *)(lVar7 + 0x110);
        uVar12 = uVar12 + 1;
      } while (lVar7 != 0);
    }
    if ((DAT_ffffffff837c9e78 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
      sx_xunlock(&proctree_lock,0,0);
    }
    else {
      sx_sunlock(&proctree_lock,0,0);
    }
    if (*param_4 < uVar12) {
      uVar12 = *param_4;
    }
    __ptr = malloc((ulong)uVar12 * 0x48);
    lVar7 = 0;
    sx_slock(&proctree_lock,0,0,0);
    if ((uVar12 != 0) && (lVar13 = *(long *)(param_2 + 0x108), lVar13 != 0)) {
      lVar11 = 0;
      do {
        bzero((void *)((long)__ptr + lVar11),0x48);
        *(undefined4 *)((long)__ptr + lVar11) = *(undefined4 *)(lVar13 + 0xbc);
        *(undefined4 *)((long)__ptr + lVar11 + 4) = *(undefined4 *)(lVar13 + 0xa28);
        *(undefined4 *)((long)__ptr + lVar11 + 8) = 1;
        lVar7 = FUN_ffffffff80e12a90(lVar13);
        if (lVar7 == param_2) {
          pbVar1 = (byte *)((long)__ptr + lVar11 + 8);
          *pbVar1 = *pbVar1 | 2;
        }
        lVar7 = lVar11 + 0x48;
      } while (((ulong)uVar12 * 0x48 + -0x48 != lVar11) &&
              (lVar13 = *(long *)(lVar13 + 0x110), lVar11 = lVar7, lVar13 != 0));
    }
    sx_sunlock(&proctree_lock,0,0);
    uVar2 = *(undefined8 *)(param_4 + 0x10);
    copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
    iVar6 = copyout(__ptr,uVar2,lVar7);
    free(__ptr);
    sx_slock(&proctree_lock,0,0,0);
    mtx_lock_flags(lVar8,0,0,0);
    if (__stack_chk_guard == local_38) {
      return iVar6;
    }
    goto LAB_ffffffff80d0c26c;
  case 6:
    iVar6 = 0x5e;
    if ((((*(byte *)(*(long *)(param_1 + 0x140) + 0x40) & 1) == 0) &&
        (iVar6 = 0x16, 0xffffff7f < *param_4 - 0x81)) && (param_4[1] < 2)) {
      lVar8 = param_2 + 0x148;
      mtx_unlock_flags(lVar8,0,0,0);
      if ((*(byte *)(param_2 + 0x3c8) & 4) == 0) {
        param_2 = *(long *)(param_2 + 0x100);
      }
      bzero(local_a8,0x70);
      local_98 = *param_4;
      iVar6 = 3;
      local_90 = 0x10001;
      local_8c = *(undefined4 *)(*(long *)(param_1 + 8) + 0xbc);
      local_88 = *(undefined4 *)(*(long *)(param_1 + 0x140) + 8);
      param_4[3] = 0;
      param_4[4] = 0xffffffff;
      uVar12 = param_4[1];
      lVar7 = *(long *)((ulong)((uVar12 & 1) == 0) * 0x10 + 0xf8 + param_2);
      while (lVar7 != 0) {
        if (((uVar12 & 2) == 0) || (*(uint *)(lVar7 + 0xa28) == param_4[2])) {
          mtx_lock_flags(lVar7 + 0x148,0,0,0);
          iVar5 = p_cansignal(param_1,lVar7,*param_4);
          if (iVar5 == 0) {
            FUN_ffffffff80768800(lVar7,*param_4,local_a8);
            param_4[3] = param_4[3] + 1;
            iVar6 = 0;
          }
          else if (iVar6 == 3) {
            param_4[4] = *(uint *)(lVar7 + 0xbc);
            iVar6 = iVar5;
          }
          mtx_unlock_flags(lVar7 + 0x148,0,0,0);
          uVar12 = param_4[1];
        }
        plVar10 = (long *)(lVar7 + 0x110);
        if ((uVar12 & 1) != 0) {
          plVar10 = (long *)(lVar7 + 0xe8);
        }
        lVar7 = *plVar10;
      }
      mtx_lock_flags(lVar8,0,0,0);
    }
    break;
  case 7:
    iVar6 = 0x10;
    if (((*(byte *)(param_2 + 0xb1) & 8) == 0) && (*(int *)(param_2 + 0x338) == 0)) {
      uVar12 = *param_4;
      if (uVar12 == 3) {
        *(byte *)(param_2 + 0xb4) = *(byte *)(param_2 + 0xb4) | 6;
      }
      else if (uVar12 == 2) {
        uVar12 = *(uint *)(param_2 + 0xb4);
        if ((uVar12 & 4) == 0) {
          *(uint *)(param_2 + 0xb4) = uVar12 | 2;
        }
        else {
          iVar6 = 1;
          if (*(long *)(param_1 + 8) != param_2) break;
          *(uint *)(param_2 + 0xb4) = uVar12 & 0xfffffffb;
        }
      }
      else {
        iVar6 = 0x16;
        if ((uVar12 != 1) || (iVar6 = 1, *(long *)(param_1 + 8) != param_2)) break;
        *(byte *)(param_2 + 0xb4) = *(byte *)(param_2 + 0xb4) & 0xf9;
      }
      goto LAB_ffffffff80d0c0bb;
    }
    break;
  case 8:
    uVar12 = 0xffffffff;
    if (((*(byte *)(param_2 + 0xb4) & 2) == 0) && (uVar12 = 0, (*(byte *)(param_2 + 0xb1) & 8) != 0)
       ) {
      uVar12 = *(uint *)(*(long *)(param_2 + 0xe0) + 0xbc);
    }
    *param_4 = uVar12;
LAB_ffffffff80d0c0bb:
    iVar6 = 0;
    break;
  default:
switchD_ffffffff80d0bac7_default:
    iVar6 = 0x16;
  }
LAB_ffffffff80d0c0be:
  if (__stack_chk_guard == local_38) {
    return iVar6;
  }
LAB_ffffffff80d0c26c:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}

