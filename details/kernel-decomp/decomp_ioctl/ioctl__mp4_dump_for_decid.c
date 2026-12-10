// ioctl__mp4_dump_for_decid @ ffffffff80e5f2d0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__mp4_dump_for_decid(long param_1,long param_2,int *param_3)

{
  long lVar1;
  int *piVar2;
  int iVar3;
  undefined8 uVar4;
  
  lVar1 = *(long *)(param_1 + 0xa8);
  piVar2 = *(int **)(param_1 + 0xb0);
  iVar3 = _mtx_trylock_flags_(lVar1 + 0x790,0,0,0);
  if (iVar3 == 0) {
    return 0x18;
  }
  uVar4 = 0xfffffffd;
  if (param_2 < 0x4014421c) {
    if (param_2 == 0x4008421f) {
      param_3[1] = 0;
      param_3[1] = (uint)*(byte *)(lVar1 + 0x4e1);
      *(undefined1 *)(lVar1 + 0x4e1) = 1;
    }
    else {
      if (param_2 != 0x40084220) goto LAB_ffffffff80e5f482;
      param_3[1] = 0;
      param_3[1] = (uint)*(byte *)(lVar1 + 0x4e1);
      *(undefined1 *)(lVar1 + 0x4e1) = 0;
    }
  }
  else if (param_2 == 0x4014421c) {
    *param_3 = 0x14;
    param_3[1] = piVar2[1];
    param_3[2] = *piVar2;
    param_3[3] = piVar2[8];
    param_3[4] = piVar2[9];
  }
  else if (param_2 == 0xc0144215) {
    uVar4 = 0xffffffff;
    if (*param_3 != 0x14) goto LAB_ffffffff80e5f482;
    if (param_3[2] == -1) {
      if (*(char *)(lVar1 + 0x878) == '\0') goto LAB_ffffffff80e5f482;
      ref_mp4_coredump_finish_core(lVar1);
      FUN_ffffffff80b16df0();
      *(undefined8 *)(lVar1 + 0x858) = 0;
      *(undefined8 *)(lVar1 + 0x860) = 0;
      *(undefined8 *)(lVar1 + 0x868) = 0;
      *(undefined8 *)(lVar1 + 0x870) = 0;
      *(undefined1 *)(lVar1 + 0x878) = 0;
      piVar2[0] = -1;
      piVar2[1] = 0;
      piVar2[2] = 0;
      piVar2[8] = 0;
      piVar2[9] = 0;
    }
    else {
      if (param_3[2] != 0x5ffff) goto LAB_ffffffff80e5f482;
      param_3[3] = -1;
    }
  }
  else {
    if (param_2 != 0xc014420b) goto LAB_ffffffff80e5f482;
    *(undefined1 *)(lVar1 + 0x878) = 0;
    uVar4 = 0xffffffff;
    if ((*param_3 != 0x14) || (param_3[2] != 0)) goto LAB_ffffffff80e5f482;
    *(int *)(lVar1 + 0x508) = *(int *)(lVar1 + 0x508) + 1;
    *(undefined8 *)(lVar1 + 0x4f4) = 0x20001120240;
    if (*(int *)(lVar1 + 0x4ec) == 0) {
      taskqueue_enqueue(*(undefined8 *)(lVar1 + 0x740),lVar1 + 0x6e0);
    }
    param_3[3] = 0x5ffff;
    *piVar2 = param_3[4];
    piVar2[1] = param_3[1];
    piVar2[8] = param_3[2];
    piVar2[9] = param_3[3];
  }
  uVar4 = 0;
LAB_ffffffff80e5f482:
  mtx_unlock_flags(lVar1 + 0x790,0,0,0);
  return uVar4;
}

