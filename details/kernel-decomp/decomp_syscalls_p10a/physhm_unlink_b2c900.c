// physhm_unlink_b2c900 @ ffffffff80b2c900  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 physhm_unlink_b2c900(long param_1,undefined8 param_2)

{
  int *piVar1;
  long lVar2;
  undefined8 *puVar3;
  long lVar4;
  int iVar5;
  undefined8 uVar6;
  long *plVar7;
  long *plVar8;
  long *plVar9;
  long *plVar10;
  
  mtx_lock_flags(&DAT_ffffffff83db6950,0,0,0);
  plVar10 = DAT_ffffffff83db6960;
  do {
    if (plVar10 == (long *)0x0) {
      mtx_unlock_flags(&DAT_ffffffff83db6950,0,0,0);
      return 2;
    }
    iVar5 = strncmp(param_2,plVar10[4],0x400);
    if (-1 < iVar5) {
      if (iVar5 == 0) {
        lVar2 = plVar10[5];
        uVar6 = maybe_vaccess(1,*(undefined2 *)(lVar2 + 0x10),*(undefined4 *)(lVar2 + 8),
                              *(undefined4 *)(lVar2 + 0xc),0x80,*(undefined8 *)(param_1 + 0x140),0);
        if ((int)uVar6 != 0) {
          mtx_unlock_flags(&DAT_ffffffff83db6950,0,0,0);
          return uVar6;
        }
        plVar7 = (long *)plVar10[1];
        if ((long *)*plVar10 == (long *)0x0) {
          plVar8 = (long *)plVar10[2];
          iVar5 = (int)plVar10[3];
          if (plVar7 != (long *)0x0) goto LAB_ffffffff80b2ca27;
          plVar7 = (long *)0x0;
        }
        else {
          if (plVar7 != (long *)0x0) break;
          plVar8 = (long *)plVar10[2];
          iVar5 = (int)plVar10[3];
          plVar7 = (long *)*plVar10;
LAB_ffffffff80b2ca27:
          plVar7[2] = (long)plVar8;
        }
        if (plVar8 == (long *)0x0) {
          plVar8 = (long *)0x0;
          DAT_ffffffff83db6960 = plVar7;
        }
        else if ((long *)*plVar8 == plVar10) {
          *plVar8 = (long)plVar7;
        }
        else {
          plVar8[1] = (long)plVar7;
        }
        goto LAB_ffffffff80b2cab8;
      }
      plVar10 = plVar10 + 1;
    }
    plVar10 = (long *)*plVar10;
  } while( true );
  do {
    plVar9 = plVar7;
    plVar7 = (long *)*plVar9;
  } while ((long *)*plVar9 != (long *)0x0);
  plVar7 = (long *)plVar9[1];
  plVar8 = (long *)plVar9[2];
  iVar5 = (int)plVar9[3];
  if (plVar7 != (long *)0x0) {
    plVar7[2] = (long)plVar8;
  }
  if (plVar8 == (long *)0x0) {
    DAT_ffffffff83db6960 = plVar7;
  }
  else if ((long *)*plVar8 == plVar9) {
    *plVar8 = (long)plVar7;
  }
  else {
    plVar8[1] = (long)plVar7;
  }
  plVar9[3] = plVar10[3];
  if ((long *)plVar9[2] == plVar10) {
    plVar8 = plVar9;
  }
  plVar9[2] = plVar10[2];
  lVar2 = *plVar10;
  plVar9[1] = plVar10[1];
  *plVar9 = lVar2;
  puVar3 = (undefined8 *)plVar10[2];
  if (puVar3 == (undefined8 *)0x0) {
    DAT_ffffffff83db6960 = plVar9;
  }
  else if ((long *)*puVar3 == plVar10) {
    *puVar3 = plVar9;
  }
  else {
    puVar3[1] = plVar9;
  }
  *(long **)(*plVar10 + 0x10) = plVar9;
  if (plVar10[1] != 0) {
    *(long **)(plVar10[1] + 0x10) = plVar9;
  }
LAB_ffffffff80b2cab8:
  if (iVar5 == 0) {
    while( true ) {
      if (plVar7 == (long *)0x0) {
        if (DAT_ffffffff83db6960 == (long *)0x0) goto LAB_ffffffff80b2cd46;
      }
      else if (((int)plVar7[3] != 0) || (plVar7 == DAT_ffffffff83db6960)) goto LAB_ffffffff80b2cd3f;
      plVar9 = (long *)*plVar8;
      if (plVar9 == plVar7) {
        plVar9 = (long *)plVar8[1];
        if ((int)plVar9[3] == 1) {
          *(undefined4 *)(plVar9 + 3) = 0;
          *(undefined4 *)(plVar8 + 3) = 1;
          plVar7 = (long *)plVar8[1];
          lVar2 = *plVar7;
          plVar8[1] = lVar2;
          if (lVar2 != 0) {
            *(long **)(lVar2 + 0x10) = plVar8;
          }
          puVar3 = (undefined8 *)plVar8[2];
          plVar7[2] = (long)puVar3;
          if (puVar3 == (undefined8 *)0x0) {
            DAT_ffffffff83db6960 = plVar7;
          }
          else if (plVar8 == (long *)*puVar3) {
            *puVar3 = plVar7;
          }
          else {
            puVar3[1] = plVar7;
          }
          *plVar7 = (long)plVar8;
          plVar8[2] = (long)plVar7;
          plVar9 = (long *)plVar8[1];
        }
        lVar2 = *plVar9;
        if ((lVar2 == 0) || (*(int *)(lVar2 + 0x18) == 0)) {
          if ((plVar9[1] == 0) || (*(int *)(plVar9[1] + 0x18) == 0)) goto LAB_ffffffff80b2cad0;
        }
        else if ((plVar9[1] == 0) || (*(int *)(plVar9[1] + 0x18) == 0)) {
          *(undefined4 *)(lVar2 + 0x18) = 0;
          plVar7 = (long *)*plVar9;
          *(undefined4 *)(plVar9 + 3) = 1;
          lVar2 = plVar7[1];
          *plVar9 = lVar2;
          if (lVar2 != 0) {
            *(long **)(lVar2 + 0x10) = plVar9;
          }
          puVar3 = (undefined8 *)plVar9[2];
          plVar7[2] = (long)puVar3;
          if (puVar3 == (undefined8 *)0x0) {
            DAT_ffffffff83db6960 = plVar7;
          }
          else if (plVar9 == (long *)*puVar3) {
            *puVar3 = plVar7;
          }
          else {
            puVar3[1] = plVar7;
          }
          plVar7[1] = (long)plVar9;
          plVar9[2] = (long)plVar7;
          plVar9 = (long *)plVar8[1];
        }
        *(int *)(plVar9 + 3) = (int)plVar8[3];
        *(undefined4 *)(plVar8 + 3) = 0;
        if (plVar9[1] != 0) {
          *(undefined4 *)(plVar9[1] + 0x18) = 0;
        }
        plVar7 = (long *)plVar8[1];
        lVar2 = *plVar7;
        plVar8[1] = lVar2;
        if (lVar2 != 0) {
          *(long **)(lVar2 + 0x10) = plVar8;
        }
        puVar3 = (undefined8 *)plVar8[2];
        plVar7[2] = (long)puVar3;
        if (puVar3 == (undefined8 *)0x0) {
          DAT_ffffffff83db6960 = plVar7;
          *plVar7 = (long)plVar8;
        }
        else if (plVar8 == (long *)*puVar3) {
          *puVar3 = plVar7;
          *plVar7 = (long)plVar8;
        }
        else {
          puVar3[1] = plVar7;
          *plVar7 = (long)plVar8;
        }
        goto LAB_ffffffff80b2cd2f;
      }
      if ((int)plVar9[3] == 1) {
        *(undefined4 *)(plVar9 + 3) = 0;
        *(undefined4 *)(plVar8 + 3) = 1;
        plVar7 = (long *)*plVar8;
        lVar2 = plVar7[1];
        *plVar8 = lVar2;
        if (lVar2 != 0) {
          *(long **)(lVar2 + 0x10) = plVar8;
        }
        puVar3 = (undefined8 *)plVar8[2];
        plVar7[2] = (long)puVar3;
        if (puVar3 == (undefined8 *)0x0) {
          DAT_ffffffff83db6960 = plVar7;
        }
        else if (plVar8 == (long *)*puVar3) {
          *puVar3 = plVar7;
        }
        else {
          puVar3[1] = plVar7;
        }
        plVar7[1] = (long)plVar8;
        plVar8[2] = (long)plVar7;
        plVar9 = (long *)*plVar8;
      }
      lVar2 = *plVar9;
      if ((lVar2 != 0) && (*(int *)(lVar2 + 0x18) != 0)) goto LAB_ffffffff80b2ccd8;
      lVar4 = plVar9[1];
      if ((lVar4 != 0) && (*(int *)(lVar4 + 0x18) != 0)) break;
LAB_ffffffff80b2cad0:
      *(undefined4 *)(plVar9 + 3) = 1;
      plVar7 = plVar8;
      plVar8 = (long *)plVar8[2];
    }
    if ((lVar2 == 0) || (*(int *)(lVar2 + 0x18) == 0)) {
      *(undefined4 *)(lVar4 + 0x18) = 0;
      plVar7 = (long *)plVar9[1];
      *(undefined4 *)(plVar9 + 3) = 1;
      lVar2 = *plVar7;
      plVar9[1] = lVar2;
      if (lVar2 != 0) {
        *(long **)(lVar2 + 0x10) = plVar9;
      }
      puVar3 = (undefined8 *)plVar9[2];
      plVar7[2] = (long)puVar3;
      if (puVar3 == (undefined8 *)0x0) {
        DAT_ffffffff83db6960 = plVar7;
      }
      else if (plVar9 == (long *)*puVar3) {
        *puVar3 = plVar7;
      }
      else {
        puVar3[1] = plVar7;
      }
      *plVar7 = (long)plVar9;
      plVar9[2] = (long)plVar7;
      plVar9 = (long *)*plVar8;
    }
LAB_ffffffff80b2ccd8:
    *(int *)(plVar9 + 3) = (int)plVar8[3];
    *(undefined4 *)(plVar8 + 3) = 0;
    if (*plVar9 != 0) {
      *(undefined4 *)(*plVar9 + 0x18) = 0;
    }
    plVar7 = (long *)*plVar8;
    lVar2 = plVar7[1];
    *plVar8 = lVar2;
    if (lVar2 != 0) {
      *(long **)(lVar2 + 0x10) = plVar8;
    }
    puVar3 = (undefined8 *)plVar8[2];
    plVar7[2] = (long)puVar3;
    if (puVar3 == (undefined8 *)0x0) {
      DAT_ffffffff83db6960 = plVar7;
    }
    else if (plVar8 == (long *)*puVar3) {
      *puVar3 = plVar7;
    }
    else {
      puVar3[1] = plVar7;
    }
    plVar7[1] = (long)plVar8;
LAB_ffffffff80b2cd2f:
    plVar8[2] = (long)plVar7;
    plVar7 = DAT_ffffffff83db6960;
    if (DAT_ffffffff83db6960 != (long *)0x0) {
LAB_ffffffff80b2cd3f:
      *(undefined4 *)(plVar7 + 3) = 0;
    }
  }
LAB_ffffffff80b2cd46:
  mtx_unlock_flags(&DAT_ffffffff83db6950,0,0,0);
  puVar3 = (undefined8 *)plVar10[5];
  LOCK();
  piVar1 = (int *)((long)puVar3 + 0x14);
  iVar5 = *piVar1;
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (iVar5 == 1) {
    vm_object_deallocate(*puVar3);
    uma_zfree(DAT_ffffffff83db6968,puVar3,0);
  }
  free((void *)plVar10[4]);
  uma_zfree(DAT_ffffffff83db6958,plVar10,0);
  return 0;
}

