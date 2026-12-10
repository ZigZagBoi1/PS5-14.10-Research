// ioctl__bt @ ffffffff80a5ff50  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__bt(undefined8 param_1,long param_2,int *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  undefined8 uVar3;
  int iVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 local_38;
  long local_30;
  
  local_30 = __stack_chk_guard;
  if (param_2 == 0x8004622a) {
    iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
    if (iVar2 == 0) {
LAB_ffffffff80a6007a:
      uVar3 = 1;
      goto LAB_ffffffff80a6007f;
    }
    DAT_ffffffff83cc2778 = 0xa0000;
    if (*param_3 - 1U < 4) {
      DAT_ffffffff83cc2778 = (*param_3 - 1U) * 0x20000 + 0x20000;
    }
    iVar2 = 0;
    goto switchD_ffffffff80a60059_caseD_80206218;
  }
  if (DAT_ffffffff83cc2fb8 == 0) {
    iVar2 = -0x7fd0cdff;
    goto switchD_ffffffff80a60059_caseD_80206218;
  }
  if (param_2 == 0xc0106206) {
LAB_ffffffff80a5ffcb:
    iVar2 = FUN_ffffffff80a5c9a0(*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),1,0);
    goto switchD_ffffffff80a60059_caseD_80206218;
  }
  if ((((uint)param_2 & 0xff) - 0x34 < 0xfffffff7) &&
     (iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140)), iVar2 == 0))
  goto LAB_ffffffff80a6007a;
  iVar2 = 3;
  if (param_2 < 0x80106208) {
    if (param_2 < 0x80086202) {
      if (param_2 < 0x80046209) {
        if (param_2 == 0x20046204) {
          iVar2 = FUN_ffffffff80a5c690();
        }
        else if (param_2 == 0x20046205) {
          iVar2 = FUN_ffffffff80a5c850();
        }
        else if (param_2 == 0x20046226) {
          iVar2 = FUN_ffffffff80a5f170();
        }
      }
      else {
        switch(param_2) {
        case 0x80046209:
          iVar2 = FUN_ffffffff80a5ccc0(*param_3);
          break;
        case 0x80046210:
          goto switchD_ffffffff80a6010a_caseD_8010620f;
        case 0x80046219:
          iVar4 = *param_3;
          iVar2 = 0;
          if (1 < iVar4 - 1U) {
            iVar4 = 0;
          }
          *(char *)(DAT_ffffffff83cc2fb8 + 0x75f64) = (char)iVar4;
          break;
        case 0x8004622b:
          iVar2 = FUN_ffffffff806a4c60(&local_38);
          if (iVar2 == 0) {
            iVar2 = FUN_ffffffff80a60680
                              (local_38,(short)*param_3,*(undefined2 *)((long)param_3 + 2));
          }
          break;
        case 0x8004622c:
          iVar2 = FUN_ffffffff806a4c60(&local_38);
          if (iVar2 == 0) {
            iVar2 = FUN_ffffffff80a608c0
                              (local_38,(short)*param_3,*(undefined2 *)((long)param_3 + 2));
          }
        }
      }
    }
    else {
      switch(param_2) {
      case 0x80086202:
        iVar2 = FUN_ffffffff80a5c480(*(undefined8 *)param_3);
        break;
      case 0x80086203:
        iVar2 = FUN_ffffffff80a5c4e0(*(undefined8 *)param_3);
        break;
      case 0x8008620a:
        iVar2 = FUN_ffffffff80a5cdc0(*(undefined8 *)param_3);
        break;
      case 0x8008620b:
        iVar2 = FUN_ffffffff80a5d0e0(*(undefined8 *)param_3);
        break;
      case 0x80086213:
switchD_ffffffff80a6010a_caseD_8010620f:
        iVar2 = -0x7fd0cbfd;
        break;
      case 0x80086225:
        iVar2 = FUN_ffffffff80a5f110(*(undefined8 *)param_3);
        break;
      case 0x80086234:
        iVar2 = FUN_ffffffff80a5c5f0(*(undefined8 *)param_3);
      }
    }
    goto switchD_ffffffff80a60059_caseD_80206218;
  }
  if (0x80206215 < param_2) {
    switch(param_2) {
    case 0x80206216:
      iVar2 = FUN_ffffffff80a5df60
                        (*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),
                         *(undefined8 *)(param_3 + 4),param_3[6],1);
      break;
    case 0x80206217:
      iVar2 = FUN_ffffffff80a5e200
                        (*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),
                         *(undefined8 *)(param_3 + 4),param_3[6]);
      break;
    case 0x80206218:
    case 0x80206219:
    case 0x8020621a:
    case 0x8020621b:
    case 0x8020621c:
    case 0x8020621d:
    case 0x8020621e:
    case 0x8020621f:
    case 0x80206220:
    case 0x80206221:
    case 0x80206222:
    case 0x80206223:
    case 0x80206224:
    case 0x80206225:
    case 0x80206226:
    case 0x80206227:
    case 0x80206228:
    case 0x80206229:
    case 0x8020622a:
    case 0x8020622b:
    case 0x8020622c:
    case 0x8020622e:
    case 0x8020622f:
      break;
    case 0x8020622d:
      iVar2 = FUN_ffffffff80a60a40
                        (*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),
                         *(undefined8 *)(param_3 + 4));
      break;
    case 0x80206230:
      iVar2 = FUN_ffffffff806a4c60(&local_38);
      if (iVar2 == 0) {
        iVar2 = FUN_ffffffff80a60c50
                          (local_38,*(undefined8 *)param_3,(char)param_3[6],
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
      }
      break;
    case 0x80206231:
      iVar2 = FUN_ffffffff806a4c60(&local_38);
      if (iVar2 == 0) {
        iVar2 = FUN_ffffffff80a60d10
                          (local_38,*(undefined8 *)param_3,(char)param_3[6],
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
      }
      break;
    case 0x80206232:
      iVar2 = FUN_ffffffff806a4c60(&local_38);
      if (iVar2 == 0) {
        iVar2 = FUN_ffffffff80a60dd0
                          (local_38,*(undefined8 *)param_3,(char)param_3[6],
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
      }
      break;
    case 0x80206233:
      iVar2 = FUN_ffffffff806a4c60(&local_38);
      if (iVar2 == 0) {
        iVar2 = FUN_ffffffff80a60e90
                          (local_38,*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),
                           *(undefined8 *)(param_3 + 4));
      }
      break;
    default:
      if (param_2 == 0xc0106206) goto LAB_ffffffff80a5ffcb;
      if (param_2 == 0xc0106237) {
        iVar2 = FUN_ffffffff80a5c9a0(*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),1,1);
      }
    }
    goto switchD_ffffffff80a60059_caseD_80206218;
  }
  switch(param_2) {
  case 0x80106208:
    iVar2 = FUN_ffffffff80a5cc10(*(undefined8 *)param_3,param_3[2]);
    break;
  case 0x80106209:
  case 0x8010620a:
  case 0x8010620b:
  case 0x8010620c:
  case 0x8010620d:
  case 0x8010620e:
  case 0x80106210:
  case 0x80106213:
  case 0x80106214:
  case 0x80106215:
  case 0x80106216:
  case 0x80106217:
  case 0x80106218:
  case 0x80106219:
  case 0x8010621a:
  case 0x8010621b:
  case 0x8010621c:
  case 0x8010621d:
  case 0x8010621e:
  case 0x8010621f:
  case 0x80106220:
  case 0x80106221:
  case 0x80106222:
  case 0x80106223:
  case 0x80106224:
  case 0x80106225:
  case 0x80106226:
  case 0x80106229:
  case 0x8010622a:
  case 0x8010622b:
  case 0x8010622c:
  case 0x8010622d:
  case 0x80106230:
  case 0x80106231:
  case 0x80106232:
  case 0x80106233:
  case 0x80106234:
    break;
  case 0x8010620f:
  case 0x80106211:
  case 0x80106212:
    goto switchD_ffffffff80a6010a_caseD_8010620f;
  case 0x80106227:
    iVar2 = FUN_ffffffff80a5e3f0(*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2));
    break;
  case 0x80106228:
    iVar2 = FUN_ffffffff80a5e4d0(*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),1);
    break;
  case 0x8010622e:
    iVar2 = FUN_ffffffff806a4c60(&local_38);
    if (iVar2 == 0) {
      iVar2 = FUN_ffffffff80a60b10(local_38,*(undefined8 *)param_3,(char)param_3[2]);
    }
    break;
  case 0x8010622f:
    iVar2 = FUN_ffffffff806a4c60(&local_38);
    if (iVar2 == 0) {
      iVar2 = FUN_ffffffff80a60bb0(local_38,*(undefined8 *)param_3,(char)param_3[2]);
    }
    break;
  case 0x80106235:
    uVar3 = *(undefined8 *)param_3;
    uVar6 = *(undefined8 *)(param_3 + 2);
    uVar5 = 0;
    goto LAB_ffffffff80a603fd;
  case 0x80106236:
    uVar3 = *(undefined8 *)param_3;
    uVar6 = *(undefined8 *)(param_3 + 2);
    uVar5 = 1;
LAB_ffffffff80a603fd:
    iVar2 = FUN_ffffffff80a5ca50(uVar3,uVar6,uVar5);
    break;
  default:
    switch(param_2) {
    case 0x80186201:
      iVar2 = FUN_ffffffff80a5c190(*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),param_3[4],1)
      ;
      break;
    case 0x80186207:
      iVar2 = FUN_ffffffff80a5cab0(*(undefined8 *)param_3,*(undefined8 *)(param_3 + 2),param_3[4]);
      break;
    case 0x80186223:
      iVar2 = FUN_ffffffff80a5e710
                        (*param_3,*(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4),1);
      break;
    case 0x80186224:
      iVar2 = FUN_ffffffff80a5ebe0
                        (*param_3,*(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
    }
  }
switchD_ffffffff80a60059_caseD_80206218:
  *(long *)(param_5 + 0x408) = (long)iVar2;
  uVar3 = 0;
LAB_ffffffff80a6007f:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar3;
}

