// ioctl__mp4_dump_for_syscore @ ffffffff80e5ecd0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__mp4_dump_for_syscore(long param_1,long param_2,int *param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  uint uVar2;
  long lVar3;
  int *piVar4;
  char cVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  undefined8 uVar9;
  
  lVar3 = *(long *)(param_1 + 0xa8);
  piVar4 = *(int **)(param_1 + 0xb0);
  iVar6 = FUN_ffffffff80811800(*(undefined8 *)(param_5 + 0x140));
  if (iVar6 == 0) {
    return 1;
  }
  iVar6 = _mtx_trylock_flags_(lVar3 + 0x790,0,0,0);
  if (iVar6 == 0) {
    return 0x18;
  }
  uVar9 = 0xfffffffd;
  if (param_2 < 0x8008410f) {
    if (param_2 < 0x40184115) {
      if (param_2 == 0x4008411f) {
        param_3[1] = 0;
        param_3[1] = (uint)*(byte *)(lVar3 + 0x4e0);
        *(undefined1 *)(lVar3 + 0x4e0) = 1;
      }
      else {
        if (param_2 != 0x40084120) goto LAB_ffffffff80e5f06c;
        param_3[1] = 0;
        param_3[1] = (uint)*(byte *)(lVar3 + 0x4e0);
        *(undefined1 *)(lVar3 + 0x4e0) = 0;
      }
    }
    else if (param_2 == 0x40184115) {
      *param_3 = 0x18;
      param_3[2] = *piVar4;
      param_3[1] = piVar4[1];
      param_3[3] = 0x10002;
      *(ulong *)(lVar3 + 0x6d8) = *(long *)(lVar3 + 0x6d0) + 0x1fU & 0xffffffffffffffe0;
      if ((*(byte *)(lVar3 + 0x4ec) & 8) == 0) {
        uVar7 = 0;
        param_3[4] = 0;
        param_3[5] = 0;
      }
      else {
        param_3[4] = -0x20000;
        param_3[5] = 0x1000000;
        *(undefined8 *)(lVar3 + 0x760) = 0;
        uVar7 = param_3[4];
      }
      param_3[4] = *(ushort *)(lVar3 + 0x4ec) | uVar7;
    }
    else {
      if (param_2 != 0x40204117) goto LAB_ffffffff80e5f06c;
      *param_3 = 0x20;
      param_3[2] = *piVar4;
      param_3[1] = piVar4[2];
      param_3[3] = 0x10002;
      param_3[4] = piVar4[3];
      param_3[5] = DAT_ffffffff84030530;
      if ((*(byte *)(lVar3 + 0x4ec) & 0x10) == 0) {
        uVar7 = 0;
        param_3[6] = 0;
        param_3[7] = 0;
      }
      else {
        param_3[6] = -0x30000;
        param_3[7] = DAT_ffffffff84030530;
        *(undefined8 *)(lVar3 + 0x768) = 0;
        uVar7 = param_3[6];
      }
      param_3[6] = *(ushort *)(lVar3 + 0x4ec) | uVar7;
    }
  }
  else if (param_2 < 0x800c4129) {
    if (param_2 == 0x8008410f) {
      uVar9 = 0x16;
      if (*param_3 != 8) goto LAB_ffffffff80e5f06c;
      ref_mp4_coredump_finish_core(lVar3);
      piVar4[0] = -1;
      piVar4[1] = 0;
      piVar4[2] = 0;
    }
    else {
      if (param_2 != 0x800c410b) goto LAB_ffffffff80e5f06c;
      *(undefined4 *)(lVar3 + 0x4f8) = 0x100;
      *(int *)(lVar3 + 0x508) = *(int *)(lVar3 + 0x508) + 1;
      uVar9 = 0x16;
      if (*param_3 != 0xc) goto LAB_ffffffff80e5f06c;
      uVar7 = *(uint *)(lVar3 + 0x4f0);
      *piVar4 = param_3[2];
      uVar7 = uVar7 & 0xfeed0000 | 0x1120212;
      piVar4[1] = param_3[1];
LAB_ffffffff80e5efdf:
      *(uint *)(lVar3 + 0x4f4) = uVar7;
      if (*(int *)(lVar3 + 0x4ec) == 0) {
        taskqueue_enqueue(*(undefined8 *)(lVar3 + 0x740),lVar3 + 0x6e0);
      }
      *(undefined1 *)(lVar3 + 0x4e2) = 1;
    }
  }
  else {
    if (param_2 == 0x800c4129) {
      *(undefined4 *)(lVar3 + 0x4f8) = 0x101;
      *(int *)(lVar3 + 0x508) = *(int *)(lVar3 + 0x508) + 1;
      uVar9 = 0x16;
      if (*param_3 != 0xc) goto LAB_ffffffff80e5f06c;
      uVar7 = *(uint *)(lVar3 + 0x4f0) & 0xfeed0000 | 0x1120220;
      goto LAB_ffffffff80e5efdf;
    }
    if (((param_2 != 0x8014410d) || (uVar9 = 0x16, *param_3 != 0x14)) ||
       (*(long *)(piVar4 + 4) == 0)) goto LAB_ffffffff80e5f06c;
    iVar6 = param_3[4];
    iVar1 = param_3[3];
    iVar8 = FUN_ffffffff80d2f940();
    if ((iVar8 == 0) || (cVar5 = FUN_ffffffff802bae50(lVar3,piVar4,iVar1,iVar6), cVar5 == '\0'))
    goto LAB_ffffffff80e5f06c;
    piVar4[2] = param_3[1];
    uVar7 = param_3[3];
    piVar4[3] = uVar7;
    uVar2 = param_3[4];
    *(ulong *)(lVar3 + 0x748) = (ulong)uVar7 + *(long *)(piVar4 + 4);
    *(ulong *)(lVar3 + 0x750) = (ulong)uVar2;
    taskqueue_enqueue(*(undefined8 *)(lVar3 + 0x740),lVar3 + 0x6e0);
  }
  uVar9 = 0;
LAB_ffffffff80e5f06c:
  mtx_unlock_flags(lVar3 + 0x790,0,0,0);
  return uVar9;
}

