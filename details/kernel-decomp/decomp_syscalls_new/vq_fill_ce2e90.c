// vq_fill_ce2e90 @ ffffffff80ce2e90  (PS5 kernel 14.22, Ghidra decompilation)


void vq_fill_ce2e90(long param_1,undefined8 *param_2)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  ulong uVar7;
  ulong uVar8;
  long lVar9;
  ulong uVar10;
  
  lVar1 = *(long *)(param_1 + 0x50);
  bzero(param_2,0x18);
  *param_2 = *(undefined8 *)(param_1 + 0x20);
  param_2[1] = *(undefined8 *)(param_1 + 0x28);
  if ((lVar1 == 0) ||
     (((*(byte *)(lVar1 + 0x9d) < 0xb && ((0x587U >> (*(byte *)(lVar1 + 0x9d) & 0x1f) & 1) != 0)) &&
      ((*(byte *)(lVar1 + 0xa2) & 1) == 0)))) {
    if (*(short *)(param_1 + 0x66) == 0) {
      iVar4 = 0;
    }
    else {
      iVar4 = (int)*(char *)(param_1 + 0x14c);
    }
    *(int *)((long)param_2 + 0x14) = iVar4;
    if (lVar1 == 0) {
      return;
    }
  }
  else {
    *(undefined4 *)((long)param_2 + 0x14) = 0;
  }
  if (*(byte *)(lVar1 + 0x9d) < 2) {
    uVar10 = *(ulong *)(param_1 + 0x58);
    iVar4 = 0;
    uVar7 = (*(long *)(param_1 + 0x28) + uVar10) - *(long *)(param_1 + 0x20);
    if (uVar10 < uVar7) {
      iVar4 = 0;
      do {
        while( true ) {
          maybe_vm_page_lookup(lVar1 + 0x18,0,0);
          lVar6 = vm_page_lookup(lVar1);
          uVar8 = uVar10;
          lVar9 = lVar1;
          if (lVar6 == 0) {
            do {
              lVar2 = *(long *)(lVar9 + 0xb0);
              if (lVar2 == 0) goto LAB_ffffffff80ce2f8f;
              uVar8 = uVar8 + *(long *)(lVar9 + 0xb8);
              maybe_vm_page_lookup(lVar2 + 0x18,0,0);
              _rw_wunlock_cookie(lVar9 + 0x18,0,0);
              lVar6 = vm_page_lookup(lVar2);
              lVar9 = lVar2;
            } while (lVar6 == 0);
          }
          iVar5 = maybe_vm_page_sleep_if_busy(lVar6);
          if (iVar5 == 0) break;
          _rw_wunlock_cookie(lVar9 + 0x18,0,0);
        }
        if (*(int *)(lVar6 + 0x6c) == -1) {
          vm_page_test_dirty(lVar6);
          if (*(int *)(lVar6 + 0x70) == 0) goto LAB_ffffffff80ce30ab;
        }
        else if (*(int *)(lVar6 + 0x70) == 0) {
LAB_ffffffff80ce30ab:
          if (*(char *)(lVar9 + 0x9d) == '\0') {
LAB_ffffffff80ce3100:
            iVar4 = iVar4 + 1;
          }
          else if (*(char *)(lVar9 + 0x9d) == '\x01') {
            pcVar3 = *(code **)(PTR_PTR_ffffffff81d03e08 + 0x38);
            if (0xd < ((ulong)((long)&LAB_ffffffff80475028 + -(long)pcVar3) >> 3 |
                      -(long)pcVar3 << 0x3d)) {
              acl_free(&DAT_ffffffff82ac97e0,pcVar3);
            }
            iVar5 = (*pcVar3)(lVar9,(long)uVar8 >> 0xe,0,0);
            if (iVar5 == 0) goto LAB_ffffffff80ce3100;
          }
        }
LAB_ffffffff80ce2f8f:
        _rw_wunlock_cookie(lVar9 + 0x18,0,0);
        uVar10 = uVar10 + 0x4000;
      } while (uVar10 < uVar7);
    }
    *(int *)(param_2 + 2) = iVar4;
  }
  return;
}

