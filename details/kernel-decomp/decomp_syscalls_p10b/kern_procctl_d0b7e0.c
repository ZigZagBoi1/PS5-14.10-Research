// kern_procctl_d0b7e0 @ ffffffff80d0b7e0  (PS5 kernel 14.22, Ghidra decompilation)


int kern_procctl_d0b7e0(undefined8 param_1,int param_2,undefined4 param_3,uint param_4,
                       undefined8 param_5)

{
  long lVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  ulong *in_GS_OFFSET;
  bool bVar6;
  
  if (8 < param_4) {
    return 0x16;
  }
  if ((0x17cU >> (param_4 & 0x1f) & 1) == 0) {
    if ((0x82U >> (param_4 & 0x1f) & 1) == 0) {
      return 0x16;
    }
    sx_slock(&proctree_lock,0,0,0);
    if (param_2 != 2) {
      iVar3 = 0x16;
      if (param_2 != 0) goto LAB_ffffffff80d0ba2e;
      goto LAB_ffffffff80d0b895;
    }
    lVar5 = pgfind(param_3);
    iVar3 = 3;
    if (lVar5 == 0) goto LAB_ffffffff80d0ba2e;
    iVar2 = 0;
    mtx_unlock_flags(lVar5 + 0x48,0,0,0);
    lVar5 = *(long *)(lVar5 + 0x10);
    if (lVar5 != 0) {
      iVar3 = 1;
      do {
        while( true ) {
          lVar1 = lVar5 + 0x148;
          mtx_lock_flags(lVar1,0,0,0);
          if ((*(int *)(lVar5 + 0xb8) != 0) && (iVar4 = p_cansee_4b0bf0(param_1), iVar4 == 0))
          break;
          mtx_unlock_flags(lVar1,0,0);
LAB_ffffffff80d0b95e:
          lVar5 = *(long *)(lVar5 + 0xd0);
          if (lVar5 == 0) {
            bVar6 = iVar3 != 0;
            iVar3 = 0;
            if ((bVar6) && (iVar3 = iVar2, iVar2 == 0)) goto LAB_ffffffff80d0ba29;
            goto LAB_ffffffff80d0ba2e;
          }
        }
        iVar4 = FUN_ffffffff80d0ba80(param_1,lVar5,param_4);
        mtx_unlock_flags(lVar1,0,0);
        if (iVar4 != 0) {
          if (iVar2 == 0) {
            iVar2 = iVar4;
          }
          goto LAB_ffffffff80d0b95e;
        }
        lVar5 = *(long *)(lVar5 + 0xd0);
        iVar3 = 0;
      } while (lVar5 != 0);
      goto LAB_ffffffff80d0ba2e;
    }
LAB_ffffffff80d0ba29:
    iVar3 = 3;
  }
  else {
    if (param_2 != 0) {
      return 0x16;
    }
    if (param_4 - 4 < 4) {
      sx_slock(&proctree_lock,0,0,0);
LAB_ffffffff80d0b895:
      lVar5 = pfind(param_3);
      if (lVar5 == 0) goto LAB_ffffffff80d0ba29;
      bVar6 = true;
    }
    else {
      if (param_4 - 2 < 2) {
        sx_xlock(&proctree_lock,0,0,0);
        goto LAB_ffffffff80d0b895;
      }
      lVar5 = pfind(param_3);
      if (lVar5 == 0) {
        return 3;
      }
      bVar6 = false;
    }
    iVar3 = p_cansee_4b0bf0(param_1,lVar5);
    if (iVar3 == 0) {
      iVar3 = FUN_ffffffff80d0ba80(param_1,lVar5,param_4,param_5);
    }
    mtx_unlock_flags(lVar5 + 0x148,0,0,0);
    if (!bVar6) {
      return iVar3;
    }
  }
LAB_ffffffff80d0ba2e:
  if ((DAT_ffffffff837c9e78 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    sx_xunlock();
  }
  else {
    sx_sunlock(&proctree_lock,0,0);
  }
  return iVar3;
}

