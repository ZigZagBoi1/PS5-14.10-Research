// ioctl__dmem @ ffffffff805dac60  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4
ioctl__dmem(undefined8 param_1,long param_2,long *param_3,undefined8 param_4,long param_5)

{
  undefined *puVar1;
  code *pcVar2;
  bool bVar3;
  int iVar4;
  uint uVar5;
  undefined4 uVar6;
  long lVar7;
  long lVar8;
  ulong uVar9;
  undefined8 uVar10;
  undefined4 uVar11;
  long lVar12;
  undefined4 uVar13;
  long *in_GS_OFFSET;
  ulong local_38;
  
  iVar4 = FUN_ffffffff80811c50(*(undefined8 *)(param_5 + 0x140));
  if (iVar4 != 0) {
    return 1;
  }
  iVar4 = FUN_ffffffff80811c90(*(undefined8 *)(param_5 + 0x140));
  if (iVar4 != 0) {
    return 1;
  }
  uVar5 = FUN_ffffffff805db6e0(param_1);
  local_38 = (ulong)uVar5;
  if ((((uVar5 != 4) && (uVar5 != *(uint *)(*(long *)(param_5 + 8) + 0x5c4))) &&
      (iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140)), iVar4 == 0)) &&
     ((*(byte *)(*(long *)(param_5 + 8) + 0x588) & 0x10) == 0)) {
    return 1;
  }
  if (((param_2 - 0xc0288010U < 0xd) && ((0x1801UL >> (param_2 - 0xc0288010U & 0x3f) & 1) != 0)) &&
     ((iVar4 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140)), iVar4 == 0 &&
      ((*(byte *)(*(long *)(param_5 + 8) + 0x588) & 0x10) == 0)))) {
    return 1;
  }
  lVar7 = (long)(int)uVar5;
  lVar8 = lVar7 * 0x138;
  pcVar2 = (code *)(&DAT_ffffffff83710eb8)[lVar7 * 0x27];
  puVar1 = &DAT_ffffffff83710e60 + lVar8;
  if (pcVar2 != (code *)0x0) {
    if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + -(long)pcVar2) >> 3 | -(long)pcVar2 << 0x3d))
    {
      acl_free(&DAT_ffffffff81cf7910,pcVar2);
    }
    (*pcVar2)(puVar1);
  }
  uVar6 = 0x16;
  if (param_2 < 0xc018800c) {
    if (param_2 < 0x80188008) {
      if (param_2 < 0x80108002) {
        if (param_2 == 0x40048023) {
          *(undefined4 *)param_3 = 0;
          uVar6 = FUN_ffffffff805dc2f0(param_5,puVar1,param_3);
        }
        else if (param_2 == 0x4008800a) {
          lVar8 = FUN_ffffffff805ce170(puVar1);
          *param_3 = lVar8;
          uVar6 = 0;
        }
        else if (param_2 == 0x80048022) {
          uVar6 = FUN_ffffffff805d3250(param_5,puVar1,(int)*param_3);
        }
      }
      else if ((param_2 == 0x80108002) || (param_2 == 0x80108015)) {
        lVar8 = *param_3;
        if (lVar8 - 0x2500000000U < 0x58000001) {
          local_38 = lVar8 + 0x7ffffdb00000000U >> 0x1b;
        }
        uVar6 = FUN_ffffffff805cdd10
                          (local_38 & 0xffffffff,*(undefined8 *)(*in_GS_OFFSET + 8),lVar8,param_3[1]
                           ,(param_2 == 0x80108002) * '\x02');
      }
      else if (param_2 == 0x80108017) {
        uVar6 = FUN_ffffffff805fdc20(*param_3,(int)param_3[1],*(undefined4 *)((long)param_3 + 0xc));
      }
      goto switchD_ffffffff805dadbc_caseD_c0188010;
    }
    if (param_2 < 0x80288012) {
      if (param_2 == 0x80188008) {
        uVar6 = FUN_ffffffff805dba30(*param_3,param_3[1],(int)param_3[2]);
      }
      else if (param_2 == 0x8018801f) {
        uVar6 = 0x19;
        if (uVar5 == 4) {
          uVar6 = FUN_ffffffff805dc180(param_5,param_3);
        }
      }
      else if (param_2 == 0x80188025) {
        uVar10 = FUN_ffffffff80cdfe50(param_5);
        uVar6 = FUN_ffffffff805dc4a0(param_5,uVar10,*param_3,param_3[1],(int)param_3[2]);
      }
      goto switchD_ffffffff805dadbc_caseD_c0188010;
    }
    if (param_2 != 0x80288012) {
      if (param_2 == 0xc010801a) {
        uVar6 = dmem_resize_segment(local_38,*param_3,(int)param_3[1],param_3);
      }
      else if (param_2 == 0xc0108026) {
        uVar6 = FUN_ffffffff805dc550
                          (param_5,puVar1,(int)*param_3,*(undefined4 *)((long)param_3 + 4),
                           param_3 + 1);
      }
      goto switchD_ffffffff805dadbc_caseD_c0188010;
    }
    iVar4 = (int)*param_3;
    if (iVar4 == 0) {
      uVar5 = 0;
    }
    else if (iVar4 == 1) {
      uVar5 = DAT_ffffffff83710e58;
      if (DAT_ffffffff83710e58 == 0xffffffff) goto LAB_ffffffff805db591;
    }
    else {
      if (iVar4 != 2) {
LAB_ffffffff805db591:
        printf("[KERNEL] WARNING: DMEMIOCQUERY unit %d\n");
        goto switchD_ffffffff805dadbc_caseD_c0188010;
      }
      uVar5 = 4;
    }
    uVar6 = FUN_ffffffff805cf9c0
                      (uVar5,param_3[2],*(undefined4 *)((long)param_3 + 4),(int)param_3[1],0,
                       param_3[3],param_3[4]);
    goto switchD_ffffffff805dadbc_caseD_c0188010;
  }
  if (param_2 < 0xc0288001) {
    switch(param_2) {
    case 0xc018800c:
      uVar6 = FUN_ffffffff805dbae0(param_3,param_3 + 1,(int)param_3[2]);
      break;
    case 0xc018800d:
      iVar4 = ucred_caps0_bit62(*(undefined8 *)(*in_GS_OFFSET + 0x140));
      if ((iVar4 != 0) || (uVar6 = 1, (*(byte *)(*(long *)(param_5 + 8) + 0x588) & 0x10) != 0)) {
        uVar6 = FUN_ffffffff805dbb50(puVar1,*param_3,param_3[1],(int)param_3[2]);
      }
      break;
    case 0xc018800e:
      iVar4 = ucred_caps0_bit62(*(undefined8 *)(*in_GS_OFFSET + 0x140));
      if ((iVar4 != 0) || (uVar6 = 1, (*(byte *)(*(long *)(param_5 + 8) + 0x588) & 0x10) != 0)) {
        uVar6 = dmem_control_release(puVar1,*param_3,param_3[1],(int)param_3[2]);
      }
      break;
    case 0xc018800f:
      uVar6 = dmem_set_pid_and_prot
                        (puVar1,*(undefined8 *)(*in_GS_OFFSET + 8),*param_3,param_3[1],
                         (int)param_3[2],*(undefined4 *)((long)param_3 + 0x14));
      break;
    case 0xc0188010:
    case 0xc0188011:
    case 0xc0188012:
    case 0xc0188013:
    case 0xc0188014:
    case 0xc0188015:
    case 0xc0188016:
    case 0xc0188017:
    case 0xc0188018:
    case 0xc0188019:
    case 0xc018801a:
    case 0xc018801b:
    case 0xc018801c:
      break;
    case 0xc018801d:
      FUN_ffffffff805cc270(puVar1);
      if ((&DAT_ffffffff83710eb0)[lVar7 * 0x27] == *in_GS_OFFSET) {
        (&DAT_ffffffff83710eed)[lVar8] = (&DAT_ffffffff83710eed)[lVar8] + '\x01';
      }
      else {
        (&DAT_ffffffff83710eb0)[lVar7 * 0x27] = *in_GS_OFFSET;
      }
      FUN_ffffffff805cc360();
      uVar6 = 0x16;
      if (0xffffffcf < (int)param_3[2] - 0x31U) {
        uVar9 = (ulong)((int)param_3[2] - 1);
        uVar6 = 0;
        *param_3 = *(long *)(&DAT_ffffffff837114c0 + uVar9 * 8);
        param_3[1] = *(long *)(&DAT_ffffffff83711640 + uVar9 * 8);
      }
      FUN_ffffffff805cc210(puVar1);
      FUN_ffffffff805cc320(puVar1);
      FUN_ffffffff805cc360(puVar1);
      break;
    default:
      switch(param_2) {
      case 0xc0208004:
        uVar6 = FUN_ffffffff805db790(puVar1,*param_3,param_3 + 1,param_3 + 2,param_3 + 3);
        break;
      case 0xc0208016:
        uVar6 = FUN_ffffffff805d0130(local_38,param_3,param_3[1],param_3[2],param_3 + 3);
        break;
      case 0xc0208021:
        if (param_3[2] == 0x10000) {
          *(undefined4 *)((long)param_3 + 0x1c) = 0;
          uVar6 = FUN_ffffffff805d2e50
                            (param_5,puVar1,(undefined4 *)((long)param_3 + 0x1c),*param_3,param_3[1]
                             ,(int)param_3[3]);
        }
        break;
      case 0xc0208024:
        iVar4 = FUN_ffffffff808119c0(*(undefined8 *)(param_5 + 0x140));
        if (iVar4 != 0) {
          return 1;
        }
        uVar10 = FUN_ffffffff80cdfe50(param_5);
        uVar6 = FUN_ffffffff805d39a0
                          (param_5,puVar1,uVar10,*param_3,param_3[1],(int)param_3[2],
                           *(undefined4 *)((long)param_3 + 0x14),(int)param_3[3],
                           *(undefined4 *)((long)param_3 + 0x1c),param_3);
      }
    }
    goto switchD_ffffffff805dadbc_caseD_c0188010;
  }
  uVar9 = param_2 - 0xc0288001;
  if (uVar9 < 0x1c) {
    if ((0x18001UL >> (uVar9 & 0x3f) & 1) == 0) {
      if ((0xc000000UL >> (uVar9 & 0x3f) & 1) != 0) {
        if (*(uint *)(param_3 + 4) != 0xffffffff) {
          lVar12 = (long)(int)DAT_ffffffff83710e58;
          lVar8 = lVar12 * 0x8000000;
          *param_3 = lVar8 + 0x2500000000;
          param_3[1] = lVar8 + 0x2504400000;
          if (*(uint *)(param_3 + 4) < 0x15) {
            uVar6 = FUN_ffffffff805cc730
                              (lVar12,0,*(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0x5d0));
          }
        }
        goto switchD_ffffffff805dadbc_caseD_c0188010;
      }
      goto LAB_ffffffff805db026;
    }
  }
  else {
LAB_ffffffff805db026:
    if (param_2 == 0xc030801e) {
      uVar6 = 0x19;
      if (uVar5 == 4) {
        uVar6 = FUN_ffffffff805dbef0(param_5,param_3);
      }
      goto switchD_ffffffff805dadbc_caseD_c0188010;
    }
    if (param_2 != 0xc0308020) goto switchD_ffffffff805dadbc_caseD_c0188010;
  }
  if (((((*(byte *)(*(long *)(param_5 + 8) + 0x588) & 1) != 0) && (10 < (int)param_3[4])) &&
      (lVar12 = FUN_ffffffff80cdfe50(param_5),
      (uint)((ulong)(lVar12 + -0xff0000000) >> 0x23) < 0x1fffffff)) || ((int)param_3[4] < 0))
  goto switchD_ffffffff805dadbc_caseD_c0188010;
  if (param_2 == 0xc0288011) {
    if (2 < uVar5 - 1) goto LAB_ffffffff805db3dc;
    *param_3 = 0;
    param_3[1] = *(long *)(&DAT_ffffffff83710f08 + lVar8);
    bVar3 = false;
LAB_ffffffff805db482:
    uVar6 = 0;
    uVar11 = *(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0x5d0);
  }
  else {
    if (param_2 == 0xc0288010) {
      local_38 = (ulong)DAT_ffffffff83710e58;
      if (DAT_ffffffff83710e58 == 0) {
        uVar6 = 2;
        goto switchD_ffffffff805dadbc_caseD_c0188010;
      }
      bVar3 = false;
    }
    else {
LAB_ffffffff805db3dc:
      if (((uVar5 == 0) && (DAT_ffffffff81c94159 == '\0')) && (*param_3 < 0x1000000000)) {
        lVar8 = 0x2000600000;
        if ((ulong)param_3[3] < 0x200000) {
          lVar8 = 0x2000000000;
        }
        *param_3 = lVar8;
        lVar8 = FUN_ffffffff80c1b420(2);
        param_3[1] = lVar8 + 0x2000000000;
      }
      uVar6 = 0x16;
      if (param_2 == 0xc0308020) {
        if ((*(byte *)((long)param_3 + 0x2b) & 0x30) != 0)
        goto switchD_ffffffff805dadbc_caseD_c0188010;
        bVar3 = true;
      }
      else {
        bVar3 = false;
      }
    }
    if ((int)local_38 != 4) goto LAB_ffffffff805db482;
    uVar6 = *(undefined4 *)((long)param_3 + 0x24);
    uVar11 = 0xffffffff;
    local_38 = 4;
  }
  uVar13 = 0;
  if (bVar3) {
    uVar13 = (undefined4)param_3[5];
  }
  uVar6 = FUN_ffffffff805cc730
                    (local_38,uVar6,uVar11,*(undefined8 *)(*in_GS_OFFSET + 8),*param_3,param_3[1],
                     param_3[2],param_3[3],(int)param_3[4],uVar13,param_3);
switchD_ffffffff805dadbc_caseD_c0188010:
  pcVar2 = (code *)(&DAT_ffffffff83710ec0)[lVar7 * 0x27];
  if (pcVar2 != (code *)0x0) {
    if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + -(long)pcVar2) >> 3 | -(long)pcVar2 << 0x3d))
    {
      acl_free(&DAT_ffffffff81cf7930,pcVar2);
    }
    (*pcVar2)(puVar1);
  }
  return uVar6;
}

