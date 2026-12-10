// ioctl__dipsw_dev @ ffffffff80cf4f10  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* name basis: cdevsw */

undefined8
ioctl__dipsw_dev(undefined8 param_1,long param_2,uint *param_3,undefined8 param_4,long param_5)

{
  ushort uVar1;
  code *pcVar2;
  byte bVar3;
  int iVar4;
  undefined8 uVar5;
  uint uVar6;
  byte bVar7;
  undefined8 *in_GS_OFFSET;
  undefined1 local_48 [32];
  long local_28;
  
  local_28 = __stack_chk_guard;
  iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
  if (iVar4 == 0) {
    uVar5 = 0x16;
    if (param_2 < 0x40088808) {
      if (param_2 != 0x40048806) {
        if (param_2 != 0x40048807) goto LAB_ffffffff80cf53a9;
LAB_ffffffff80cf512a:
        iVar4 = FUN_ffffffff807eb640();
        if (((iVar4 == 0) && (iVar4 = FUN_ffffffff807eb560(), iVar4 == 0)) &&
           (iVar4 = FUN_ffffffff807eb960(), iVar4 == 0)) {
          uVar6 = 0;
        }
        else {
          uVar6 = (uint)((DAT_ffffffff83f017f0 & 4) == 0);
        }
        *param_3 = uVar6;
        goto LAB_ffffffff80cf53a7;
      }
LAB_ffffffff80cf5175:
      iVar4 = FUN_ffffffff807eb640();
      uVar6 = 0;
      if (iVar4 == 0) {
        iVar4 = FUN_ffffffff807eb560();
        if (iVar4 == 0) {
          iVar4 = FUN_ffffffff807eb960();
          uVar6 = 0;
          if (iVar4 == 0) goto LAB_ffffffff80cf51b1;
        }
        uVar6 = ~DAT_ffffffff83f017f0 & 1;
      }
LAB_ffffffff80cf51b1:
      uVar5 = 0;
      *param_3 = uVar6;
      goto LAB_ffffffff80cf53a9;
    }
LAB_ffffffff80cf500e:
    uVar5 = 0x16;
    if (param_2 == 0x40088808) {
      iVar4 = FUN_ffffffff807eb640();
      uVar6 = 0;
      if (iVar4 == 0) {
        iVar4 = FUN_ffffffff807eb560();
        if (iVar4 == 0) {
          iVar4 = FUN_ffffffff807eb960();
          uVar6 = 0;
          if (iVar4 == 0) goto LAB_ffffffff80cf5122;
        }
        uVar6 = ~(DAT_ffffffff83f017f0 >> 0x18) & 1;
      }
    }
    else {
      if (param_2 != 0x40088809) goto LAB_ffffffff80cf53a9;
      iVar4 = FUN_ffffffff807eb640();
      uVar6 = 0;
      if (iVar4 == 0) {
        iVar4 = FUN_ffffffff807eb560();
        if (iVar4 == 0) {
          iVar4 = FUN_ffffffff807eb960();
          uVar6 = 0;
          if (iVar4 == 0) goto LAB_ffffffff80cf5122;
        }
        uVar6 = (uint)((DAT_ffffffff83f017f0 >> 0x18 & 0x40) == 0);
      }
    }
LAB_ffffffff80cf5122:
    uVar5 = 0;
    param_3[1] = uVar6;
    goto LAB_ffffffff80cf53a9;
  }
  uVar5 = 0x16;
  if (param_2 < 0x80028801) {
    if (0x40048806 < param_2) {
      if (param_2 == 0x40048807) goto LAB_ffffffff80cf512a;
      goto LAB_ffffffff80cf500e;
    }
    if (param_2 != 0x20008800) {
      if (param_2 != 0x40048806) goto LAB_ffffffff80cf53a9;
      goto LAB_ffffffff80cf5175;
    }
    mtx_lock_flags(&DAT_ffffffff83f017a8,0,0,0);
    spinlock_enter(&DAT_ffffffff83f017c8,0,0,0);
    _DAT_ffffffff83f017d0 = 0xffffffffffffffff;
    _DAT_ffffffff83f017d8 = 0xffffffffffffffff;
    _DAT_ffffffff83f017e0 = 0xffffffffffffffff;
    _DAT_ffffffff83f017e8 = 0xffffffffffffffff;
    iVar4 = FUN_ffffffff807eb720();
    if (iVar4 == 0) {
      iVar4 = FUN_ffffffff807eb560();
      if (iVar4 != 0) {
        _DAT_ffffffff83f017d0 = _DAT_ffffffff83f017d0 & 0xfffffffffffffffa | 4;
        iVar4 = FUN_ffffffff807eb8e0();
        if (iVar4 != 0) {
          _DAT_ffffffff83f017d8 = _DAT_ffffffff83f017d8 & 0xffffffff87ffffff;
          _DAT_ffffffff83f017e0 = _DAT_ffffffff83f017e0 & 0xfffffffffffeffff;
        }
      }
      _DAT_ffffffff83f017e8 = _DAT_ffffffff83f017e8 & 0x7fffffffffffffff;
      DAT_ffffffff83f01814 = 1;
    }
LAB_ffffffff80cf5383:
    spinlock_exit(&DAT_ffffffff83f017c8,0,0,0);
    mtx_unlock_flags(&DAT_ffffffff83f017a8,0,0,0);
  }
  else {
    if (0x80108804 < param_2) {
      if (param_2 == 0x80108805) {
        uVar5 = 0x16;
        if (*(long *)(param_3 + 2) == 0x20) {
          uVar5 = *(undefined8 *)param_3;
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          uVar5 = copyin(uVar5,local_48,0x20);
          if ((int)uVar5 == 0) {
            uVar5 = FUN_ffffffff80cf49b0(local_48,*(undefined8 *)(param_3 + 2));
          }
        }
        goto LAB_ffffffff80cf53a9;
      }
      if (param_2 == 0x8010880a) {
        uVar5 = 0x16;
        if (*(long *)(param_3 + 2) == 0x20) {
          FUN_ffffffff80cf5410(local_48);
          uVar5 = *(undefined8 *)param_3;
          copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
          uVar5 = copyout(local_48,uVar5,0x20);
        }
        goto LAB_ffffffff80cf53a9;
      }
      if ((param_2 != 0xc0088803) || (uVar1 = (ushort)*param_3, 0xff < uVar1))
      goto LAB_ffffffff80cf53a9;
      iVar4 = FUN_ffffffff80cf4570(uVar1);
      uVar6 = 0;
      if (iVar4 != 0) {
        uVar6 = (uint)((*(byte *)((long)&DAT_ffffffff83f017f0 + (ulong)(uVar1 >> 3)) >> (uVar1 & 7)
                       & 1) == 0);
      }
      goto LAB_ffffffff80cf5122;
    }
    if (param_2 == 0x80028801) {
      uVar6 = *param_3;
      uVar1 = (ushort)uVar6;
      if (0xff < uVar1) goto LAB_ffffffff80cf53a9;
      iVar4 = FUN_ffffffff80cf4570(uVar1);
      if (iVar4 == 0) goto LAB_ffffffff80cf53a7;
      mtx_lock_flags(&DAT_ffffffff83f017a8,0,0,0);
      spinlock_enter(&DAT_ffffffff83f017c8,0,0,0);
      bVar7 = (byte)uVar6;
      if (bVar7 == 0) {
        bVar3 = 4;
LAB_ffffffff80cf5368:
        DAT_ffffffff83f017d0 = DAT_ffffffff83f017d0 | bVar3;
      }
      else if (bVar7 == 2) {
        bVar3 = 1;
        goto LAB_ffffffff80cf5368;
      }
      (&DAT_ffffffff83f017d0)[uVar1 >> 3] =
           (&DAT_ffffffff83f017d0)[uVar1 >> 3] & (-2 << (bVar7 & 7) | 0xfeU >> 8 - (bVar7 & 7));
      goto LAB_ffffffff80cf5383;
    }
    if (param_2 != 0x80028802) {
      if (((param_2 == 0x80108804) && (uVar5 = 0x16, *(long *)(param_3 + 2) == 0x20)) &&
         (uVar5 = FUN_ffffffff80cf4760(local_48,0x20), (int)uVar5 == 0)) {
        uVar5 = FUN_ffffffff80cf53d0(local_48,*(undefined8 *)param_3);
      }
      goto LAB_ffffffff80cf53a9;
    }
    if (0xff < (ushort)*param_3) goto LAB_ffffffff80cf53a9;
    FUN_ffffffff80cf4690((ushort)*param_3);
  }
LAB_ffffffff80cf53a7:
  uVar5 = 0;
LAB_ffffffff80cf53a9:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar5;
}

