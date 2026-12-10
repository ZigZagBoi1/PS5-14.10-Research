// ioctl__hmd2_cmd @ ffffffff808dc430  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd2_cmd(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  code *pcVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  byte bVar7;
  undefined8 auStack_248 [27];
  undefined8 uStack_170;
  undefined8 uStack_168;
  undefined8 uStack_160;
  undefined8 local_158;
  undefined5 uStack_150;
  undefined3 local_14b;
  uint5 uStack_148;
  undefined3 uStack_143;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined5 local_130;
  undefined3 uStack_12b;
  uint local_128;
  undefined4 uStack_124;
  undefined8 local_120;
  undefined8 local_118;
  long local_30;
  
  bVar7 = 0;
  local_30 = __stack_chk_guard;
  uStack_140 = 0xffffffff808dc45f;
  iVar2 = FUN_ffffffff80e0c830();
  if (iVar2 == 1) {
    lVar3 = -0x758dfffc;
    if (param_2 < 0x8009bc19) {
      if (param_2 < 0x8004bc08) {
        if ((param_2 == 0x2000bc14) || (param_2 == 0x8001bc13)) goto LAB_ffffffff808dcf83;
        lVar4 = 0x8001bc1c;
      }
      else {
        if ((param_2 - 0x8008bc01U < 0x33) &&
           ((0x5088200d08509U >> (param_2 - 0x8008bc01U & 0x3f) & 1) != 0))
        goto LAB_ffffffff808dcf83;
        lVar4 = 0x8004bc08;
      }
    }
    else if (param_2 < 0x8010bc05) {
      if (param_2 < 0x800abc12) {
        if ((param_2 - 0x8009bc19U < 0x18) &&
           ((0x940005UL >> (param_2 - 0x8009bc19U & 0x3f) & 1) != 0)) goto LAB_ffffffff808dcf83;
        goto LAB_ffffffff808dc5d8;
      }
      if (((param_2 - 0x800abc12U < 0x23) &&
          ((0x400800001U >> (param_2 - 0x800abc12U & 0x3f) & 1) != 0)) || (param_2 == 0x800bbc16))
      goto LAB_ffffffff808dcf83;
      lVar4 = 0x800cbc03;
    }
    else if (param_2 < 0x8014bc2a) {
      if ((param_2 - 0x8010bc05U < 0x1d) &&
         ((0x10000007UL >> (param_2 - 0x8010bc05U & 0x3f) & 1) != 0)) goto LAB_ffffffff808dcf83;
      lVar4 = 0x8014bc11;
    }
    else if (param_2 < 0x8018bc02) {
      if (param_2 == 0x8014bc2a) goto LAB_ffffffff808dcf83;
      lVar4 = 0x8015bc0a;
    }
    else {
      if ((param_2 == 0x8018bc02) || (param_2 == 0x8028bc27)) goto LAB_ffffffff808dcf83;
      lVar4 = 0x8108bc32;
    }
    if (param_2 == lVar4) goto LAB_ffffffff808dcf83;
  }
LAB_ffffffff808dc5d8:
  iVar2 = -0x758dfff7;
  if (0x8009bc18 < param_2) {
    if (param_2 < 0x8010bc05) {
      if (param_2 < 0x800abc12) {
        switch(param_2) {
        case 0x8009bc19:
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dc6dc;
            iVar2 = FUN_ffffffff80e0d560(*param_3,*(undefined1 *)(param_3 + 1));
          }
          break;
        default:
          goto switchD_ffffffff808dc61a_caseD_8008bc02;
        case 0x8009bc1b:
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dca72;
            iVar2 = FUN_ffffffff80e0bd00(*param_3,*(undefined1 *)(param_3 + 1));
          }
          break;
        case 0x8009bc2b:
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dca8d;
            iVar2 = FUN_ffffffff80e0c130(*param_3,*(undefined1 *)(param_3 + 1));
          }
          break;
        case 0x8009bc2d:
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dcafc;
            iVar2 = FUN_ffffffff80e0c220(*param_3,*(undefined1 *)(param_3 + 1));
          }
          break;
        case 0x8009bc30:
          uStack_140 = 0xffffffff808dca9e;
          iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar2 == 0) {
            uStack_140 = 0xffffffff808dcaae;
            iVar2 = FUN_ffffffff80811b70(*(undefined8 *)(param_5 + 0x140));
            if (iVar2 == 0) {
              uStack_140 = 0xffffffff808dcabe;
              iVar2 = FUN_ffffffff80811b90(*(undefined8 *)(param_5 + 0x140));
              if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
            }
          }
          iVar2 = -0x758dfff7;
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dcae1;
            iVar2 = FUN_ffffffff80e0cdd0(*param_3,*(undefined1 *)(param_3 + 1));
          }
        }
      }
      else if (param_2 < 0x800abc34) {
        if (param_2 == 0x800abc12) {
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dce00;
            iVar2 = FUN_ffffffff80e0be10(*param_3,*(undefined2 *)(param_3 + 1));
          }
        }
        else {
          if (param_2 != 0x800abc29) goto switchD_ffffffff808dc61a_caseD_8008bc02;
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dc9b7;
            iVar2 = FUN_ffffffff80e0bf40(*param_3,*(undefined2 *)(param_3 + 1));
          }
        }
      }
      else if (param_2 == 0x800abc34) {
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dcdc0;
          iVar2 = FUN_ffffffff80e0d270(*param_3,*(undefined2 *)(param_3 + 1));
        }
      }
      else if (param_2 == 0x800bbc16) {
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dcde5;
          iVar2 = FUN_ffffffff80e0bc00(*param_3,(ulong)*(uint3 *)(param_3 + 1));
        }
      }
      else {
        if (param_2 != 0x800cbc03) goto switchD_ffffffff808dc61a_caseD_8008bc02;
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dc865;
          iVar2 = FUN_ffffffff80e0a7f0(*param_3,*(undefined4 *)(param_3 + 1));
        }
      }
    }
    else if (param_2 < 0x8015bc0a) {
      switch(param_2) {
      case 0x8010bc05:
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dc68c;
          iVar2 = FUN_ffffffff80e0abc0
                            (*(undefined2 *)param_3,*(undefined2 *)((long)param_3 + 2),param_3[1]);
        }
        break;
      case 0x8010bc06:
        uStack_140 = 0xffffffff808dca2f;
        iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
        iVar2 = -0x758dfff7;
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dca57;
          iVar2 = FUN_ffffffff80e0a8f0
                            (*(undefined2 *)param_3,*(undefined2 *)((long)param_3 + 2),param_3[1]);
        }
        break;
      case 0x8010bc07:
        break;
      case 0x8010bc08:
      case 0x8010bc09:
      case 0x8010bc0a:
      case 0x8010bc0b:
      case 0x8010bc0c:
      case 0x8010bc0d:
      case 0x8010bc0e:
      case 0x8010bc0f:
      case 0x8010bc10:
      case 0x8010bc11:
      case 0x8010bc12:
      case 0x8010bc13:
      case 0x8010bc14:
      case 0x8010bc15:
      case 0x8010bc16:
      case 0x8010bc17:
      case 0x8010bc18:
      case 0x8010bc19:
      case 0x8010bc1a:
      case 0x8010bc1b:
      case 0x8010bc1c:
      case 0x8010bc1d:
      case 0x8010bc1e:
      case 0x8010bc1f:
      case 0x8010bc20:
        goto switchD_ffffffff808dc61a_caseD_8008bc02;
      case 0x8010bc21:
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dca1e;
          iVar2 = FUN_ffffffff80e0ae00
                            (*(undefined2 *)param_3,*(undefined2 *)((long)param_3 + 2),param_3[1]);
        }
        break;
      default:
        if (param_2 == 0x8014bc11) {
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dcf10;
            iVar2 = FUN_ffffffff80e0b900
                              (*(undefined4 *)((long)param_3 + 0xc),*(undefined1 *)(param_3 + 2),
                               *param_3,*(undefined4 *)(param_3 + 1));
          }
        }
        else {
          if (param_2 != 0x8014bc2a) goto switchD_ffffffff808dc61a_caseD_8008bc02;
          if (param_3 != (undefined8 *)0x0) {
            local_128 = *(uint *)(param_3 + 2);
            local_158 = *param_3;
            local_130 = (undefined5)param_3[1];
            uStack_12b = (undefined3)((ulong)param_3[1] >> 0x28);
            uStack_148 = (uint5)local_128;
            uStack_143 = 0;
            uStack_160 = 0xffffffff808dc97c;
            uStack_150 = local_130;
            local_14b = uStack_12b;
            local_138 = local_158;
            iVar2 = FUN_ffffffff80e0c030();
          }
        }
      }
    }
    else if (param_2 < 0x8040bc1f) {
      if (param_2 == 0x8015bc0a) {
        uStack_140 = 0xffffffff808dce11;
        iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar2 == 0) {
          uStack_140 = 0xffffffff808dce21;
          iVar2 = FUN_ffffffff80811b70(*(undefined8 *)(param_5 + 0x140));
          if (iVar2 == 0) {
            uStack_140 = 0xffffffff808dce31;
            iVar2 = FUN_ffffffff80811b90(*(undefined8 *)(param_5 + 0x140));
            if (iVar2 == 0) {
              uStack_140 = 0xffffffff808dce41;
              iVar2 = FUN_ffffffff80811bd0(*(undefined8 *)(param_5 + 0x140));
              if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
            }
          }
        }
        iVar2 = -0x758dfff7;
        if (param_3 != (undefined8 *)0x0) {
          local_128 = (uint)((ulong)*(undefined8 *)((long)param_3 + 0xd) >> 0x18);
          uStack_124._0_1_ = (undefined1)((ulong)*(undefined8 *)((long)param_3 + 0xd) >> 0x38);
          local_158 = *param_3;
          local_130 = (undefined5)param_3[1];
          uStack_12b = (undefined3)((ulong)param_3[1] >> 0x28);
          uStack_148 = (uint5)(CONCAT17((undefined1)uStack_124,CONCAT43(local_128,uStack_12b)) >>
                              0x18);
          uStack_160 = 0xffffffff808dcea3;
          uStack_150 = local_130;
          local_14b = uStack_12b;
          local_138 = local_158;
          iVar2 = FUN_ffffffff80e0b610();
        }
      }
      else if (param_2 == 0x8018bc02) {
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dced7;
          iVar2 = FUN_ffffffff80e0a6c0(*param_3,param_3[1]);
        }
      }
      else {
        if (param_2 != 0x8028bc27) goto switchD_ffffffff808dc61a_caseD_8008bc02;
        uStack_140 = 0xffffffff808dc772;
        iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar2 == 0) {
          uStack_140 = 0xffffffff808dc782;
          iVar2 = FUN_ffffffff80811b70(*(undefined8 *)(param_5 + 0x140));
          if (iVar2 == 0) {
            uStack_140 = 0xffffffff808dc792;
            iVar2 = FUN_ffffffff80811b90(*(undefined8 *)(param_5 + 0x140));
            if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
          }
        }
        iVar2 = -0x758dfff7;
        if (param_3 != (undefined8 *)0x0) {
          local_118 = param_3[4];
          local_120 = param_3[3];
          local_158 = param_3[2];
          local_128 = (uint)local_158;
          uStack_124 = (undefined4)((ulong)local_158 >> 0x20);
          uStack_168 = *param_3;
          uStack_160 = param_3[1];
          local_130 = (undefined5)uStack_160;
          uStack_12b = (undefined3)((ulong)uStack_160 >> 0x28);
          uStack_148 = (uint5)local_118;
          uStack_143 = (undefined3)((ulong)local_118 >> 0x28);
          uStack_150 = (undefined5)local_120;
          local_14b = (undefined3)((ulong)local_120 >> 0x28);
          uStack_170 = 0xffffffff808dc80f;
          local_138 = uStack_168;
          iVar2 = FUN_ffffffff80e0cbc0();
        }
      }
    }
    else if (param_2 == 0x8040bc1f) {
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcebd;
        iVar2 = FUN_ffffffff8080f630(param_3);
      }
    }
    else if (param_2 == 0x8040bc20) {
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dceed;
        iVar2 = FUN_ffffffff8080fb30(param_3);
      }
    }
    else {
      if (param_2 != 0x8108bc32) goto switchD_ffffffff808dc61a_caseD_8008bc02;
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dc8f2;
        memcpy(&local_138,param_3,0x108);
        puVar5 = &local_138;
        puVar6 = auStack_248;
        for (lVar3 = 0x21; lVar3 != 0; lVar3 = lVar3 + -1) {
          *puVar6 = *puVar5;
          puVar5 = puVar5 + (ulong)bVar7 * -2 + 1;
          puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
        }
        iVar2 = FUN_ffffffff80e0cfd0();
      }
    }
    goto switchD_ffffffff808dc66f_caseD_8010bc07;
  }
  if (param_2 < 0x8008bc01) {
    if (param_2 < 0x8001bc1a) {
      if (param_2 == 0x2000bc14) {
        uStack_140 = 0xffffffff808dc9cb;
        iVar2 = FUN_ffffffff80e0c400();
      }
      else if (param_2 == 0x2000bc2f) {
        uStack_140 = 0xffffffff808dc9c1;
        iVar2 = FUN_ffffffff80e0caa0();
      }
      else {
        if (param_2 != 0x8001bc13) goto switchD_ffffffff808dc61a_caseD_8008bc02;
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dc729;
          iVar2 = FUN_ffffffff80e0c310(*(undefined1 *)param_3);
        }
      }
    }
    else {
      switch(param_2) {
      case 0x8004bc08:
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dc8a3;
          iVar2 = FUN_ffffffff80e0b2f0(*(undefined2 *)param_3);
        }
        break;
      case 0x8004bc09:
      case 0x8004bc0a:
      case 0x8004bc0b:
      case 0x8004bc0c:
      case 0x8004bc0d:
      case 0x8004bc0e:
      case 0x8004bc0f:
      case 0x8004bc10:
      case 0x8004bc11:
      case 0x8004bc12:
      case 0x8004bc13:
      case 0x8004bc14:
      case 0x8004bc15:
      case 0x8004bc16:
      case 0x8004bc17:
      case 0x8004bc18:
      case 0x8004bc19:
      case 0x8004bc1a:
      case 0x8004bc1b:
      case 0x8004bc1c:
      case 0x8004bc1e:
      case 0x8004bc1f:
      case 0x8004bc20:
      case 0x8004bc21:
      case 0x8004bc22:
      case 0x8004bc24:
        goto switchD_ffffffff808dc61a_caseD_8008bc02;
      case 0x8004bc1d:
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dcf1f;
          iVar2 = FUN_ffffffff80e0c910(*(undefined4 *)param_3);
        }
        break;
      case 0x8004bc23:
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dcf53;
          iVar2 = FUN_ffffffff80e0c4e0(*(undefined4 *)param_3);
        }
        break;
      case 0x8004bc25:
        uStack_140 = 0xffffffff808dcf2d;
        iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
        iVar2 = -0x758dfff7;
        if (param_3 != (undefined8 *)0x0) {
          uStack_140 = 0xffffffff808dcf44;
          iVar2 = FUN_ffffffff80e0c5b0(*(undefined1 *)param_3);
        }
        break;
      default:
        if (param_2 == 0x8001bc1a) {
          uStack_140 = 0xffffffff808dcf61;
          iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
          iVar2 = -0x758dfff7;
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dcf78;
            FUN_ffffffff808dcff0(*(undefined1 *)param_3);
            iVar2 = 0;
          }
        }
        else {
          if (param_2 != 0x8001bc1c) goto switchD_ffffffff808dc61a_caseD_8008bc02;
          if (param_3 != (undefined8 *)0x0) {
            uStack_140 = 0xffffffff808dc9fe;
            iVar2 = FUN_ffffffff80e0bae0(*(undefined1 *)param_3);
          }
        }
      }
    }
  }
  else {
    switch(param_2) {
    case 0x8008bc01:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dc62d;
        iVar2 = FUN_ffffffff80e0a5f0(*param_3);
      }
      break;
    default:
switchD_ffffffff808dc61a_caseD_8008bc02:
      iVar2 = -0x758deffd;
      break;
    case 0x8008bc04:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcc48;
        iVar2 = FUN_ffffffff80678af0(*param_3);
      }
      break;
    case 0x8008bc09:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcc06;
        iVar2 = FUN_ffffffff80e0b3e0(*param_3);
      }
      break;
    case 0x8008bc0b:
      uStack_140 = 0xffffffff808dcba2;
      iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar2 == 0) {
        uStack_140 = 0xffffffff808dcbb2;
        iVar2 = FUN_ffffffff80811b70(*(undefined8 *)(param_5 + 0x140));
        if (iVar2 == 0) {
          uStack_140 = 0xffffffff808dcbc2;
          iVar2 = FUN_ffffffff80811b90(*(undefined8 *)(param_5 + 0x140));
          if (iVar2 == 0) {
            uStack_140 = 0xffffffff808dcbd2;
            iVar2 = FUN_ffffffff80811bd0(*(undefined8 *)(param_5 + 0x140));
            if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
          }
        }
      }
      iVar2 = -0x758dfff7;
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcbf0;
        iVar2 = FUN_ffffffff80e0b710(*param_3);
      }
      break;
    case 0x8008bc0c:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcc5e;
        iVar2 = FUN_ffffffff80e0d650(*param_3);
      }
      break;
    case 0x8008bc0d:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcc32;
        iVar2 = FUN_ffffffff80e0d6e0(*param_3);
      }
      break;
    case 0x8008bc0e:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcb77;
        iVar2 = FUN_ffffffff80e0d780(*param_3);
      }
      break;
    case 0x8008bc0f:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcb91;
        iVar2 = FUN_ffffffff80e0d950(*(undefined4 *)param_3,*(undefined4 *)((long)param_3 + 4));
      }
      break;
    case 0x8008bc10:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcb61;
        iVar2 = FUN_ffffffff80e0b820(*param_3);
      }
      break;
    case 0x8008bc15:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcca3;
        iVar2 = FUN_ffffffff80e0b520(*param_3);
      }
      break;
    case 0x8008bc17:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dccfe;
        iVar2 = FUN_ffffffff80e0d360(*param_3);
      }
      break;
    case 0x8008bc18:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcce8;
        iVar2 = FUN_ffffffff80e0d450(*param_3);
      }
      break;
    case 0x8008bc1e:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcd8f;
        iVar2 = FUN_ffffffff80e0c960(*param_3);
      }
      break;
    case 0x8008bc22:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcd2a;
        iVar2 = FUN_ffffffff80e0cac0(*param_3);
      }
      break;
    case 0x8008bc24:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcc1c;
        iVar2 = FUN_ffffffff80e0c500(*param_3);
      }
      break;
    case 0x8008bc26:
      uStack_140 = 0xffffffff808dcc6f;
      iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
      iVar2 = -0x758dfff7;
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcc8d;
        iVar2 = FUN_ffffffff80e0c870(*param_3);
      }
      break;
    case 0x8008bc28:
      uStack_140 = 0xffffffff808dcb0d;
      iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar2 == 0) {
        uStack_140 = 0xffffffff808dcb1d;
        iVar2 = FUN_ffffffff80811b70(*(undefined8 *)(param_5 + 0x140));
        if (iVar2 == 0) {
          uStack_140 = 0xffffffff808dcb2d;
          iVar2 = FUN_ffffffff80811b90(*(undefined8 *)(param_5 + 0x140));
          if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
        }
      }
      iVar2 = -0x758dfff7;
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcb4b;
        iVar2 = FUN_ffffffff80e0ccc0(*param_3);
      }
      break;
    case 0x8008bc2c:
      uStack_140 = 0xffffffff808dccb4;
      iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
      iVar2 = -0x758dfff7;
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dccd2;
        iVar2 = FUN_ffffffff80e0aa50(*param_3);
      }
      break;
    case 0x8008bc2e:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcda5;
        iVar2 = FUN_ffffffff80e0c9f0(*param_3);
      }
      break;
    case 0x8008bc31:
      uStack_140 = 0xffffffff808dcd3b;
      iVar2 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar2 == 0) {
        uStack_140 = 0xffffffff808dcd4b;
        iVar2 = FUN_ffffffff80811b70(*(undefined8 *)(param_5 + 0x140));
        if (iVar2 == 0) {
          uStack_140 = 0xffffffff808dcd5b;
          iVar2 = FUN_ffffffff80811b90(*(undefined8 *)(param_5 + 0x140));
          if (iVar2 == 0) goto switchD_ffffffff808dc61a_caseD_8008bc02;
        }
      }
      iVar2 = -0x758dfff7;
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcd79;
        iVar2 = FUN_ffffffff80e0cec0(*param_3);
      }
      break;
    case 0x8008bc33:
      if (param_3 != (undefined8 *)0x0) {
        uStack_140 = 0xffffffff808dcd14;
        iVar2 = FUN_ffffffff80e0d120(*param_3);
      }
    }
  }
switchD_ffffffff808dc66f_caseD_8010bc07:
  lVar3 = (long)iVar2;
LAB_ffffffff808dcf83:
  *(long *)(param_5 + 0x408) = lVar3;
  if (__stack_chk_guard != local_30) {
    uStack_140 = 0xffffffff808dcfab;
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return 0;
}

