// kern_wait6_e14440 @ ffffffff80e14440  (PS5 kernel 14.22, Ghidra decompilation)


/* source: sys/freebsd/sys/kern/kern_exit.c (inferred from neighbours) */

int kern_wait6_e14440(long param_1,uint param_2,long param_3,uint *param_4,uint param_5,
                     undefined8 param_6,long param_7)

{
  long lVar1;
  int iVar2;
  uint uVar3;
  long lVar4;
  bool bVar5;
  int iVar6;
  long lVar7;
  int iVar8;
  long lVar9;
  long *in_GS_OFFSET;
  long local_40;
  
  lVar4 = *in_GS_OFFSET;
  if ((((*(byte *)(lVar4 + 0xef) & 1) != 0) &&
      (FUN_ffffffff8064d200((long)(int)param_2), (*(byte *)(lVar4 + 0xef) & 1) != 0)) &&
     (audit_arg_pid(param_3), (*(byte *)(lVar4 + 0xef) & 1) != 0)) {
    FUN_ffffffff8064d200((long)(int)param_5);
  }
  local_40._0_4_ = (int)param_3;
  bVar5 = (int)local_40 == 0;
  lVar4 = *(long *)(param_1 + 8);
  local_40 = param_3;
  if ((param_2 & 0xfffffffd) == 0 && bVar5) {
    mtx_lock_flags(lVar4 + 0x148,0,0,0);
    local_40 = (long)*(int *)(*(long *)(lVar4 + 0xb38) + 0x28);
    mtx_unlock_flags(lVar4 + 0x148,0,0,0);
    param_2 = 2;
  }
  iVar8 = 0x16;
  if ((param_5 & 0x36) != 0 && (param_5 & 0x7fffffc0) == 0) {
    lVar1 = lVar4 + 0x148;
    do {
      lVar7 = lVar4 + 0x148;
      if ((*(byte *)(lVar4 + 0xb3) & 8) != 0) {
        mtx_lock_flags(lVar7,0,0,0);
        *(byte *)(lVar4 + 0xb3) = *(byte *)(lVar4 + 0xb3) & 0xf7;
        mtx_unlock_flags(lVar7,0,0,0);
      }
      if ((*(byte *)(param_1 + 0x52a) & 0x80) != 0) {
        mtx_lock_flags(lVar7,0,0,0);
        *(byte *)(lVar4 + 0x563) = *(byte *)(lVar4 + 0x563) & 0xdf;
        mtx_unlock_flags(lVar7,0,0,0);
      }
      sx_xlock(&proctree_lock,0,0,0);
      lVar7 = *(long *)(lVar4 + 0xf8);
      if (lVar7 == 0) {
LAB_ffffffff80e147b0:
        lVar9 = lVar4 + 0x148;
        lVar7 = *(long *)(lVar4 + 0xc40);
        while( true ) {
          if (lVar7 == 0) {
            sx_xunlock(&proctree_lock,0,0);
            mtx_lock_flags(lVar9,0,0,0);
            if ((long)*(int *)(lVar4 + 0x1f8) == 0) {
              mtx_unlock_flags(lVar9,0,0,0);
              return 10;
            }
            *(long *)(param_1 + 0x408) = (long)*(int *)(lVar4 + 0x1f8);
            *(undefined4 *)(lVar4 + 0x1f8) = 0;
            mtx_unlock_flags(lVar9,0,0,0);
            return 0;
          }
          iVar8 = FUN_ffffffff80e15080(param_1,lVar7,param_2,local_40,0,param_5,0,0,1);
          if (iVar8 != 0) break;
          lVar7 = *(long *)(lVar7 + 0xc30);
        }
      }
      else {
        iVar8 = 0;
        do {
          iVar2 = *(int *)(lVar7 + 0xbc);
          iVar6 = FUN_ffffffff80e15080
                            (param_1,lVar7,param_2,local_40,param_4,param_5,param_6,param_7,0);
          if (iVar6 != 0) {
            if (iVar6 != 1) goto LAB_ffffffff80e14a48;
            lVar9 = lVar7 + 0x148;
            mtx_lock_flags(lVar9,0,0,0);
            if (((*(uint *)(lVar7 + 0x560) >> 0x11 ^ *(uint *)(param_1 + 0x528) >> 0x17) & 1) == 0)
            {
              spinlock_enter(lVar7 + 0x38,0,0);
              if ((((param_5 & 0x20) == 0) ||
                  (uVar3 = *(uint *)(lVar7 + 0xb0), (uVar3 & 0x800) == 0)) ||
                 (((uVar3 & 0x60000) == 0 ||
                  (((uVar3 & 0x1000) != 0 || (*(int *)(lVar7 + 0x3a0) != *(int *)(lVar7 + 0xb48)))))
                 )) {
                if (((param_5 & 2) == 0) ||
                   ((((*(uint *)(lVar7 + 0xb0) & 0x20000) == 0 ||
                     ((*(uint *)(lVar7 + 0xb0) & 0x1000) != 0)) ||
                    (*(int *)(lVar7 + 0x3a0) != *(int *)(lVar7 + 0xb48))))) {
                  spinlock_exit(lVar7 + 0x38,0,0);
                  if (((param_5 & 4) != 0) && ((*(byte *)(lVar7 + 0xb2) & 1) != 0)) {
                    sx_xunlock(&proctree_lock,0,0);
                    if ((param_5 & 8) == 0) {
                      *(byte *)(lVar7 + 0xb2) = *(byte *)(lVar7 + 0xb2) & 0xfe;
                      mtx_lock_flags(lVar1,0,0,0);
                      maybe_sigqueue_take(*(undefined8 *)(lVar7 + 0x1b0));
                      mtx_unlock_flags(lVar1,0,0,0);
                    }
                    mtx_unlock_flags(lVar9,0,0,0);
                    *param_4 = 0x13;
                    if (param_7 != 0) {
                      *(undefined4 *)(param_7 + 0x14) = 0x13;
                      *(undefined4 *)(param_7 + 8) = 6;
                    }
                    goto LAB_ffffffff80e14a48;
                  }
                  goto LAB_ffffffff80e145c0;
                }
                spinlock_exit(lVar7 + 0x38,0,0,0);
                if ((param_5 & 8) == 0) {
                  *(byte *)(lVar7 + 0xb1) = *(byte *)(lVar7 + 0xb1) | 0x10;
                }
                sx_xunlock(&proctree_lock,0,0);
                *param_4 = *(int *)(lVar7 + 0xa30) << 8 | 0x7f;
                if (param_7 != 0) {
                  *(undefined4 *)(param_7 + 0x14) = *(undefined4 *)(lVar7 + 0xa30);
                  *(undefined4 *)(param_7 + 8) = 5;
                }
              }
              else {
                spinlock_exit(lVar7 + 0x38,0,0,0);
                if ((param_5 & 8) == 0) {
                  *(byte *)(lVar7 + 0xb1) = *(byte *)(lVar7 + 0xb1) | 0x10;
                }
                sx_xunlock(&proctree_lock,0,0);
                *param_4 = *(int *)(lVar7 + 0xa30) << 8 | 0x7f;
                if (param_7 != 0) {
                  *(undefined4 *)(param_7 + 0x14) = *(undefined4 *)(lVar7 + 0xa30);
                  *(undefined4 *)(param_7 + 8) = 4;
                }
              }
              if ((param_5 & 8) == 0) {
                mtx_lock_flags(lVar1,0,0,0);
                maybe_sigqueue_take(*(undefined8 *)(lVar7 + 0x1b0));
                mtx_unlock_flags(lVar1,0,0,0);
              }
              mtx_unlock_flags(lVar9,0,0,0);
LAB_ffffffff80e14a48:
              *(long *)(param_1 + 0x408) = (long)iVar2;
              return 0;
            }
LAB_ffffffff80e145c0:
            iVar8 = iVar8 + 1;
            mtx_unlock_flags(lVar9,0,0);
          }
          lVar7 = *(long *)(lVar7 + 0xe8);
        } while (lVar7 != 0);
        if (iVar8 == 0) goto LAB_ffffffff80e147b0;
      }
      if ((param_5 & 1) != 0) {
        sx_xunlock(&proctree_lock,0,0);
        *(undefined8 *)(param_1 + 0x408) = 0;
        return 0;
      }
      mtx_lock_flags(lVar4 + 0x148,0,0);
      sx_xunlock(&proctree_lock,0,0);
      if ((*(uint *)(lVar4 + 0xb0) & 0x8000000) == 0) {
        if (((*(byte *)(param_1 + 0x52a) & 0x80) == 0) ||
           ((*(ulong *)(lVar4 + 0x560) & 0x20000000) == 0)) {
          iVar8 = ipmi_sleep_e322f0(lVar4,lVar4 + 0x130,0x105c,&DAT_ffffffff81528537,0,0,0x100);
        }
        else {
          iVar8 = 0;
          *(ulong *)(lVar4 + 0x560) = *(ulong *)(lVar4 + 0x560) & 0xffffffffdfffffff;
        }
      }
      else {
        iVar8 = 0;
        *(uint *)(lVar4 + 0xb0) = *(uint *)(lVar4 + 0xb0) & 0xf7ffffff;
      }
      mtx_unlock_flags(lVar4 + 0x148,0,0);
    } while (iVar8 == 0);
  }
  return iVar8;
}

