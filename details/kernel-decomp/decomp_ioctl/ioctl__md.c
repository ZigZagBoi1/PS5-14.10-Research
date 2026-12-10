// ioctl__md @ ffffffff807f44a0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: FreeBSD match (strong) | other evidence: md_ioctl (cdevsw) */

int ioctl__md(undefined8 param_1,undefined8 param_2,int *param_3,undefined4 param_4,
             undefined8 param_5)

{
  code *pcVar1;
  int iVar2;
  undefined8 uVar3;
  int *piVar4;
  ulong uVar5;
  long lVar6;
  int iVar7;
  uint uVar8;
  ulong uVar9;
  int local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff83908740,0,0,0);
  if (DAT_ffffffff83908738 != 0) {
    uVar3 = devtoname(param_1);
    printf("mdctlioctl(%s %lx %p %x %p)\n",uVar3,param_2,param_3,param_4,param_5);
  }
  iVar2 = 0x16;
  if (*param_3 != 0) goto LAB_ffffffff807f4518;
  switch(param_2) {
  case 0xc1c06d00:
    if (4 < (uint)param_3[2]) break;
    uVar8 = 0x200;
    if (param_3[8] != 0) {
      uVar8 = param_3[8];
    }
    if (((0x20000 < uVar8) || (uVar5 = (ulong)uVar8, *(long *)(param_3 + 6) < (long)uVar5)) ||
       ((iVar7 = -1, (*(byte *)(param_3 + 9) & 4) == 0 && (iVar7 = param_3[1], iVar7 < 0)))) break;
    piVar4 = (int *)mdnew(iVar7,&local_3c);
    if (piVar4 == (int *)0x0) {
      iVar2 = local_3c;
      break;
    }
    if ((*(byte *)(param_3 + 9) & 4) != 0) {
      param_3[1] = *piVar4;
    }
    uVar9 = *(ulong *)(param_3 + 6);
    *(ulong *)(piVar4 + 0x22) = uVar9;
    piVar4[0x24] = uVar8;
    switch(piVar4[0x20]) {
    case 0:
      *(undefined1 **)(piVar4 + 0x34) = &LAB_ffffffff8046ea18;
      iVar2 = FUN_ffffffff807f5230(piVar4,param_3);
      break;
    case 1:
      iVar2 = 0x2d;
      goto LAB_ffffffff807f48d6;
    case 2:
      *(undefined1 **)(piVar4 + 0x34) = &LAB_ffffffff8046ea20;
      iVar2 = FUN_ffffffff807f5a10(piVar4,param_3,param_5);
      break;
    case 3:
      *(undefined1 **)(piVar4 + 0x34) = &LAB_ffffffff8046ea28;
      iVar2 = FUN_ffffffff807f6360(piVar4,param_3,param_5);
      break;
    case 4:
      iVar2 = 0x21;
      *(undefined1 **)(piVar4 + 0x34) = &LAB_ffffffff8046ea30;
      if ((long)uVar9 < 1 || (uVar9 & 0x3fff) != 0) goto LAB_ffffffff807f48d6;
      goto LAB_ffffffff807f48b1;
    default:
      iVar2 = 0x58;
      goto LAB_ffffffff807f48d6;
    }
    if (iVar2 == 0) {
      uVar8 = piVar4[0x24];
      uVar5 = (ulong)uVar8;
      uVar9 = *(ulong *)(piVar4 + 0x22);
LAB_ffffffff807f48b1:
      uVar9 = (uVar8 - 1) + uVar9;
      if (uVar9 >> 0x20 == 0) {
        uVar5 = (uVar9 & 0xffffffff) % uVar5;
      }
      else {
        uVar5 = (long)uVar9 % (long)uVar5;
      }
      *(ulong *)(piVar4 + 0x22) = uVar9 - uVar5;
      maybe_mdinit();
      iVar2 = 0;
    }
    else {
LAB_ffffffff807f48d6:
      mddestroy(piVar4,param_5);
    }
    break;
  case 0xc1c06d01:
    if (((*(long *)(param_3 + 6) == 0) && ((param_3[9] & 0xffffffdfU) == 0)) &&
       (iVar2 = 2, DAT_ffffffff83908778 != (int *)0x0)) {
      piVar4 = DAT_ffffffff83908778;
      do {
        if (*piVar4 == param_3[1]) {
          if ((piVar4[0x25] == 0) || ((piVar4[0x28] & 0x20U) != 0 || param_3[9] != 0)) {
            mddestroy(piVar4,param_5);
            iVar2 = 0;
          }
          else {
            iVar2 = 0x10;
          }
          break;
        }
        piVar4 = *(int **)(piVar4 + 2);
      } while (piVar4 != (int *)0x0);
    }
    break;
  case 0xc1c06d02:
    iVar2 = 2;
    if (DAT_ffffffff83908778 != (int *)0x0) {
      piVar4 = DAT_ffffffff83908778;
      do {
        if (*piVar4 == param_3[1]) {
          param_3[2] = piVar4[0x20];
          param_3[9] = piVar4[0x28];
          *(undefined8 *)(param_3 + 6) = *(undefined8 *)(piVar4 + 0x22);
          param_3[8] = piVar4[0x24];
          iVar2 = 0;
          if (piVar4[0x20] == 2) {
            uVar3 = *(undefined8 *)(param_3 + 4);
            lVar6 = strlen(piVar4 + 0x42);
            iVar2 = FUN_ffffffff807f69c0(piVar4 + 0x42,uVar3,lVar6 + 1);
          }
          break;
        }
        piVar4 = *(int **)(piVar4 + 2);
      } while (piVar4 != (int *)0x0);
    }
    break;
  case 0xc1c06d03:
    iVar2 = 0;
    if (DAT_ffffffff83908778 != (int *)0x0) {
      iVar2 = 1;
      piVar4 = DAT_ffffffff83908778;
      do {
        if (iVar2 == 0x5e) {
          param_3[0x6e] = -1;
          iVar2 = 0x5e;
        }
        else {
          lVar6 = (long)iVar2;
          iVar2 = iVar2 + 1;
          param_3[lVar6 + 0x10] = *piVar4;
        }
        piVar4 = *(int **)(piVar4 + 2);
      } while (piVar4 != (int *)0x0);
      iVar2 = iVar2 + -1;
    }
    param_3[0x10] = iVar2;
    iVar2 = 0;
    break;
  case 0xc1c06d04:
    if ((param_3[9] & 0xffffffddU) == 0) {
      if (DAT_ffffffff83908778 != (int *)0x0) {
        piVar4 = DAT_ffffffff83908778;
        do {
          if (*piVar4 == param_3[1]) {
            if (((long)(ulong)(uint)piVar4[0x24] <= *(long *)(param_3 + 6)) &&
               (((*(long *)(piVar4 + 0x22) <= *(long *)(param_3 + 6) || (0x1f < (uint)param_3[9]))
                || (iVar2 = 0x10, (piVar4[0x28] & 0x20U) != 0)))) {
              iVar2 = FUN_ffffffff807f67d0(piVar4,param_3);
            }
            goto LAB_ffffffff807f4518;
          }
          piVar4 = *(int **)(piVar4 + 2);
        } while (piVar4 != (int *)0x0);
      }
      iVar2 = 2;
    }
    break;
  default:
    iVar2 = -3;
  }
LAB_ffffffff807f4518:
  sx_xunlock(&DAT_ffffffff83908740,0,0);
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar2;
}

