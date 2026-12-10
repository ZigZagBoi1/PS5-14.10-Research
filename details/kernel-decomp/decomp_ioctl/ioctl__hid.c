// ioctl__hid @ ffffffff808a5080  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__hid(undefined8 param_1,ulong param_2,int *param_3,undefined8 param_4,long param_5)

{
  undefined4 uVar1;
  code *pcVar2;
  int iVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  int local_34;
  long local_30;
  
  local_30 = __stack_chk_guard;
  iVar3 = -0x7fc4fffc;
  if ((long)param_2 < 0x80184808) {
    if ((long)param_2 < 0x800c4802) {
      if ((long)param_2 < 0x80084803) {
        if ((long)param_2 < 0x8004486e) {
          if (param_2 == 0x80044807) {
            if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) goto LAB_ffffffff808a6441;
            iVar3 = FUN_ffffffff805f2760(*param_3);
            if (iVar3 != 0) {
              param_2 = 0x80044807;
              goto LAB_ffffffff808a51e9;
            }
            iVar3 = FUN_ffffffff80c75580(*param_3);
          }
          else if (param_2 == 0x80044828) {
            if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) goto LAB_ffffffff808a6441;
            iVar3 = FUN_ffffffff80c75e30(*param_3);
          }
          else if (param_2 == 0x8004484f) {
            if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) goto LAB_ffffffff808a6441;
            iVar3 = FUN_ffffffff80c748d0(*param_3);
          }
        }
        else {
          switch(param_2) {
          case 0x8004486e:
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) {
LAB_ffffffff808a6441:
              uVar5 = 1;
              goto LAB_ffffffff808a6458;
            }
            iVar3 = FUN_ffffffff80c748c0();
            break;
          case 0x8004486f:
            if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) goto LAB_ffffffff808a6441;
            iVar3 = FUN_ffffffff80c78940
                              (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3 != 0);
            break;
          case 0x80044873:
            if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) goto LAB_ffffffff808a6441;
            if (*param_3 == 0) {
              iVar3 = FUN_ffffffff80c73ab0();
            }
            else {
              iVar3 = 0;
              if (*param_3 == 1) {
                iVar3 = FUN_ffffffff80c73a40();
              }
            }
            break;
          case 0x80044887:
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) goto LAB_ffffffff808a6441;
            iVar3 = FUN_ffffffff80c7a650();
          }
        }
      }
      else {
        switch(param_2) {
        case 0x80084803:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = FUN_ffffffff80c75230
                            (*param_3,param_3[1],*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          break;
        case 0x80084805:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c75310(*param_3,param_3[1],0);
          break;
        case 0x80084806:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c75540(*param_3,param_3[1]);
          break;
        case 0x80084809:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c75700
                            (*param_3,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),param_3[1] != 0
                            );
          break;
        case 0x80084813:
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = FUN_ffffffff80c78280
                            (*param_3,*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),param_3[1]);
          break;
        case 0x80084824:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c76da0(*param_3,param_3[1]);
          break;
        case 0x80084827:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c775c0(*param_3,param_3[1]);
          break;
        case 0x8008483c:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c775f0(*param_3,param_3[1]);
          break;
        case 0x8008483e:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c77590(*param_3,param_3[1]);
          break;
        case 0x80084848:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c7ba60(*param_3,param_3[1]);
          break;
        case 0x80084849:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = ref_sceHidControllerSwitchConnectionForUser(*param_3,param_3[1]);
          break;
        case 0x8008485b:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = FUN_ffffffff80c795e0
                            (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,param_3[1]);
          break;
        case 0x8008485d:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c798f0(*param_3,param_3[1]);
          break;
        case 0x8008485e:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c79920(*param_3,param_3[1]);
          break;
        case 0x80084864:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = FUN_ffffffff80c7c180(*param_3,param_3[1]);
          break;
        case 0x8008487a:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c7ab00(*param_3,param_3[1]);
        }
      }
    }
    else {
      switch(param_2) {
      case 0x8010480f:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        if (param_3[3] == 0) {
          iVar3 = FUN_ffffffff80c75cf0(param_3[2],*(undefined8 *)param_3);
        }
        else {
          iVar3 = FUN_ffffffff80c75da0(param_3[3],*(undefined8 *)param_3);
        }
        break;
      case 0x80104810:
      case 0x80104811:
      case 0x80104813:
      case 0x80104814:
      case 0x80104815:
      case 0x80104816:
      case 0x80104817:
      case 0x80104818:
      case 0x80104819:
      case 0x8010481a:
      case 0x8010481b:
      case 0x8010481c:
      case 0x8010481e:
      case 0x8010481f:
      case 0x80104820:
      case 0x80104822:
      case 0x80104823:
      case 0x80104824:
      case 0x80104825:
      case 0x80104826:
      case 0x80104827:
      case 0x80104828:
      case 0x80104829:
      case 0x8010482a:
      case 0x8010482b:
      case 0x8010482c:
      case 0x8010482e:
      case 0x80104830:
      case 0x80104831:
      case 0x80104832:
      case 0x80104833:
      case 0x80104834:
      case 0x80104835:
      case 0x80104836:
      case 0x80104838:
      case 0x8010483a:
      case 0x8010483b:
      case 0x8010483c:
      case 0x8010483e:
      case 0x8010483f:
      case 0x80104843:
      case 0x80104844:
      case 0x80104845:
      case 0x80104846:
      case 0x80104847:
      case 0x80104848:
      case 0x80104849:
      case 0x8010484d:
      case 0x8010484e:
      case 0x8010484f:
      case 0x80104851:
      case 0x80104852:
      case 0x80104853:
      case 0x80104854:
      case 0x80104855:
      case 0x80104856:
      case 0x80104857:
      case 0x80104858:
      case 0x80104859:
      case 0x8010485b:
      case 0x8010485c:
      case 0x8010485d:
      case 0x8010485e:
      case 0x8010485f:
      case 0x80104860:
      case 0x80104861:
      case 0x80104862:
      case 0x80104863:
      case 0x80104864:
      case 0x80104866:
      case 0x80104868:
      case 0x80104869:
      case 0x8010486a:
      case 0x8010486c:
      case 0x8010486d:
      case 0x8010486e:
      case 0x8010486f:
      case 0x80104870:
      case 0x80104871:
      case 0x80104872:
      case 0x80104873:
        break;
      case 0x80104812:
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c78200(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      case 0x8010481d:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c76fa0(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      case 0x80104821:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c76e50
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x8010482d:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c778f0
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*(undefined8 *)param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x8010482f:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c77a90
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,param_3[1],
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x80104837:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c78d50
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x80104839:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        lVar4 = *(long *)(param_5 + 8);
        iVar3 = *param_3;
        uVar6 = *(undefined8 *)(param_3 + 2);
        uVar5 = 0;
LAB_ffffffff808a62fd:
        iVar3 = FUN_ffffffff80c78c30(*(undefined4 *)(lVar4 + 0xbc),iVar3,uVar6,uVar5);
        break;
      case 0x8010483d:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c77510(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      case 0x80104840:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c76dd0(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      case 0x80104841:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c77270
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x80104842:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        if (param_3[1] == 0) {
          iVar3 = FUN_ffffffff80c77360
                            (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                             *(undefined8 *)(param_3 + 2));
        }
        else {
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c77470(*param_3,*(undefined8 *)(param_3 + 2));
        }
        break;
      case 0x8010484a:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = thunk_FUN_ffffffff80811840(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c787f0(*param_3,param_3[1],*(undefined8 *)(param_3 + 2));
        break;
      case 0x8010484b:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c76130(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      case 0x8010484c:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f2780(*param_3);
        if (iVar3 == 0) {
          iVar3 = FUN_ffffffff80c76210(*param_3,*(undefined8 *)(param_3 + 2));
          break;
        }
        param_2 = 0x8010484c;
LAB_ffffffff808a51e9:
        iVar3 = FUN_ffffffff805f27b0(param_2,param_3);
        break;
      case 0x80104850:
        local_34 = 0;
        if (param_3 != (int *)0x0) {
          iVar3 = FUN_ffffffff808a6660(param_5,&local_34,param_3);
          goto LAB_ffffffff808a6102;
        }
LAB_ffffffff808a6448:
        iVar3 = -0x7fc4ffff;
        break;
      case 0x8010485a:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = FUN_ffffffff80c78f70
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x80104865:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f2760(*param_3);
        if (iVar3 != 0) {
          param_2 = 0x80104865;
          goto LAB_ffffffff808a51e9;
        }
        iVar3 = FUN_ffffffff80c7b3e0
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x80104867:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f2760(*param_3);
        if (iVar3 != 0) {
          param_2 = 0x80104867;
          goto LAB_ffffffff808a51e9;
        }
        iVar3 = FUN_ffffffff80c7b4f0
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x8010486b:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c7b280(*param_3,param_3[1],*(undefined8 *)(param_3 + 2));
        break;
      case 0x80104874:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if ((iVar3 == 0) && (iVar3 = FUN_ffffffff808a6620(param_5), iVar3 == 0))
        goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c776e0(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      case 0x80104875:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if ((iVar3 == 0) && (iVar3 = FUN_ffffffff808a6620(param_5), iVar3 == 0))
        goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c7bd90(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      default:
        switch(param_2) {
        case 0x800c4802:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = FUN_ffffffff80c75070
                            (*param_3,param_3[1],param_3[2],
                             *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc));
          break;
        case 0x800c4803:
        case 0x800c4804:
        case 0x800c4805:
        case 0x800c4806:
        case 0x800c4807:
        case 0x800c4808:
        case 0x800c4809:
        case 0x800c480c:
        case 0x800c480e:
        case 0x800c480f:
        case 0x800c4810:
        case 0x800c4811:
        case 0x800c4812:
        case 0x800c4813:
        case 0x800c4814:
        case 0x800c4815:
        case 0x800c4816:
        case 0x800c4817:
        case 0x800c4819:
        case 0x800c481a:
        case 0x800c481b:
        case 0x800c481c:
        case 0x800c481d:
        case 0x800c481e:
        case 0x800c481f:
        case 0x800c4820:
        case 0x800c4821:
        case 0x800c4822:
        case 0x800c4823:
        case 0x800c4824:
        case 0x800c4825:
        case 0x800c4826:
        case 0x800c4827:
        case 0x800c4828:
        case 0x800c4829:
        case 0x800c482a:
        case 0x800c482b:
        case 0x800c482c:
        case 0x800c482d:
        case 0x800c482e:
        case 0x800c482f:
        case 0x800c4830:
        case 0x800c4831:
        case 0x800c4832:
        case 0x800c4833:
        case 0x800c4834:
        case 0x800c4835:
        case 0x800c4836:
        case 0x800c4837:
        case 0x800c4838:
        case 0x800c4839:
        case 0x800c483a:
        case 0x800c483b:
        case 0x800c483c:
        case 0x800c483d:
        case 0x800c483e:
        case 0x800c483f:
        case 0x800c4840:
        case 0x800c4841:
        case 0x800c4842:
          break;
        case 0x800c480a:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c75870(*param_3,param_3[1],param_3[2]);
          break;
        case 0x800c480b:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c75ac0(*param_3,param_3[1]);
          break;
        case 0x800c480d:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c75c60(*param_3,param_3[1],param_3[2]);
          break;
        case 0x800c4818:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c78130(*param_3,param_3[1],param_3[2]);
          break;
        case 0x800c4843:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c7bd30(*param_3,param_3[1]);
          break;
        case 0x800c4844:
          if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c7bd60(*param_3,param_3[2]);
          break;
        default:
          if (param_2 == 0x800c485c) {
            if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
            iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
            if (iVar3 == 0) goto LAB_ffffffff808a6441;
            iVar3 = FUN_ffffffff80c796b0(*param_3,param_3[1],param_3[2]);
          }
        }
      }
    }
  }
  else if ((long)param_2 < 0xc00c4877) {
    if ((long)param_2 < 0x80204829) {
      switch(param_2) {
      case 0x80184808:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c75790(*param_3,*(undefined8 *)(param_3 + 2),(char)param_3[4] != '\0')
        ;
        break;
      case 0x80184822:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        if ((char)param_3[4] == '\0') {
          iVar3 = FUN_ffffffff80c770f0
                            (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                             *(undefined8 *)(param_3 + 2));
        }
        else {
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 == 0) goto LAB_ffffffff808a6441;
          iVar3 = FUN_ffffffff80c771e0
                            (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                             *(undefined8 *)(param_3 + 2));
        }
        break;
      case 0x8018482c:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if ((iVar3 == 0) && (iVar3 = FUN_ffffffff808a6620(param_5), iVar3 == 0))
        goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c77650(*param_3,*(undefined8 *)(param_3 + 2));
        break;
      case 0x80184836:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c78e40
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
        break;
      case 0x8018483a:
        if (param_3 != (int *)0x0) {
          lVar4 = *(long *)(param_5 + 8);
          iVar3 = *param_3;
          uVar6 = *(undefined8 *)(param_3 + 2);
          uVar5 = *(undefined8 *)(param_3 + 4);
          goto LAB_ffffffff808a62fd;
        }
        goto LAB_ffffffff808a6448;
      case 0x80184845:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = FUN_ffffffff80c77e70
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,param_3[1],
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4),
                           *(undefined4 *)(*(long *)(param_5 + 8) + 0x5d4));
        break;
      case 0x8018485f:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c777c0(*(undefined8 *)(param_3 + 2),(char)param_3[4]);
        break;
      case 0x80184860:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c78030
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,param_3[1],
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4),
                           *(undefined4 *)(*(long *)(param_5 + 8) + 0x5d4));
        break;
      case 0x80184861:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        if (((char)param_3[4] != '\0') &&
           (iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140)), iVar3 == 0))
        goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c79360
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2));
        break;
      case 0x80184862:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c76ce0
                          (*param_3,*(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
        break;
      case 0x80184863:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = FUN_ffffffff80c7c090
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2),(char)param_3[4]);
        break;
      case 0x80184866:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f2760(*param_3);
        if (iVar3 != 0) {
          param_2 = 0x80184866;
          goto LAB_ffffffff808a51e9;
        }
        iVar3 = FUN_ffffffff80c7b4b0
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
        break;
      case 0x80184868:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f2760(*param_3);
        if (iVar3 != 0) {
          param_2 = 0x80184868;
          goto LAB_ffffffff808a51e9;
        }
        iVar3 = FUN_ffffffff80c7b5b0
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
        break;
      case 0x80184869:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f27a0(param_3[4]);
        if (iVar3 != 0) {
          param_2 = 0x80184869;
          goto LAB_ffffffff808a51e9;
        }
        iVar3 = FUN_ffffffff80c7b650
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),
                           *(undefined8 *)(param_3 + 2),param_3[4]);
        break;
      case 0x8018486a:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c7b330
                          (*param_3,*(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
        break;
      case 0x8018486c:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f2760(*param_3);
        if (iVar3 != 0) {
          param_2 = 0x8018486c;
          goto LAB_ffffffff808a51e9;
        }
        iVar3 = FUN_ffffffff80c7b5f0
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
        break;
      case 0x8018486d:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff805f2760(*param_3);
        if (iVar3 != 0) {
          param_2 = 0x8018486d;
          goto LAB_ffffffff808a51e9;
        }
        iVar3 = FUN_ffffffff80c7b720
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2),param_3[4]);
        break;
      case 0x80184872:
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        if (param_3[4] == 0) {
          iVar3 = FUN_ffffffff80c79d10
                            (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                             *(undefined8 *)(param_3 + 2));
        }
        else {
          iVar3 = FUN_ffffffff80c79eb0();
        }
        break;
      case 0x8018487f:
switchD_ffffffff808a5157_caseD_8018487f:
        if (param_3 != (int *)0x0) {
          iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
          if (iVar3 != 0) {
            param_2 = param_2 & 0xffffffff;
            goto LAB_ffffffff808a51e9;
          }
          goto LAB_ffffffff808a6441;
        }
LAB_ffffffff808a6413:
        iVar3 = -0x7fc4ffff;
      }
    }
    else if ((long)param_2 < 0x8028487e) {
      if (param_2 == 0x80204829) {
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff80c76530
                          (*param_3,*(undefined8 *)(param_3 + 2),param_3[4],1,
                           *(undefined8 *)(param_3 + 6));
      }
      else if (param_2 == 0x8020483f) {
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c75e90
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 4),param_3[6],(short)param_3[1],
                           *(undefined2 *)((long)param_3 + 6),param_3[2],
                           *(undefined4 *)(*(long *)(param_5 + 8) + 0x5d4));
      }
      else if (param_2 == 0x8020484d) {
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = FUN_ffffffff80c78800(*param_3,param_3[5],*(undefined8 *)(param_3 + 6));
      }
    }
    else {
      if (param_2 == 0x8028487e) goto switchD_ffffffff808a5157_caseD_8018487f;
      if (param_2 == 0x80684830) {
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if ((iVar3 == 0) && (iVar3 = FUN_ffffffff808a6620(param_5), iVar3 == 0))
        goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c77bd0(*param_3,param_3);
      }
      else if (param_2 == 0xc0084888) {
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if (iVar3 == 0) goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c7c1c0(*(undefined8 *)param_3);
      }
    }
  }
  else if ((long)param_2 < 0xc018482a) {
    switch(param_2) {
    case 0xc0104870:
      if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
      iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar3 == 0) goto LAB_ffffffff808a6441;
      iVar3 = FUN_ffffffff80c78a00(*param_3,param_3[1],*(undefined8 *)(param_3 + 2));
      break;
    case 0xc0104871:
      if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
      iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if (iVar3 == 0) goto LAB_ffffffff808a6441;
      iVar3 = FUN_ffffffff80c79b60
                        (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,param_3[1],
                         *(undefined8 *)(param_3 + 2));
      break;
    case 0xc0104872:
    case 0xc0104873:
    case 0xc0104874:
    case 0xc0104875:
    case 0xc0104876:
    case 0xc0104877:
    case 0xc010487a:
    case 0xc010487b:
    case 0xc010487e:
    case 0xc010487f:
    case 0xc0104883:
    case 0xc0104884:
    case 0xc0104887:
    case 0xc0104888:
    case 0xc010488a:
      break;
    case 0xc0104878:
      if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
      iVar3 = FUN_ffffffff80c7beb0
                        (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                         *(undefined8 *)(param_3 + 2));
      break;
    case 0xc0104879:
      if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
      iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if ((iVar3 == 0) && (iVar3 = FUN_ffffffff808a6620(param_5), iVar3 == 0))
      goto LAB_ffffffff808a6441;
      iVar3 = FUN_ffffffff80c7bf50(*param_3,*(undefined8 *)(param_3 + 2));
      break;
    case 0xc010487c:
      if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
      iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
      if ((iVar3 == 0) && (iVar3 = FUN_ffffffff808a6620(param_5), iVar3 == 0))
      goto LAB_ffffffff808a6441;
      if (param_3[1] == 0) {
        iVar3 = FUN_ffffffff80c747b0(*param_3,*(undefined8 *)(param_3 + 2));
      }
      else {
        iVar3 = FUN_ffffffff80c74730();
      }
      break;
    case 0xc010487d:
    case 0xc0104880:
    case 0xc0104881:
    case 0xc0104882:
    case 0xc0104885:
    case 0xc0104886:
    case 0xc0104889:
    case 0xc010488b:
      goto switchD_ffffffff808a5157_caseD_8018487f;
    default:
      if (param_2 == 0xc00c4877) {
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
        iVar3 = FUN_ffffffff80c7be10
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,param_3[1],
                           param_3[2]);
      }
    }
  }
  else if ((long)param_2 < 0xc018488a) {
    if ((long)param_2 < 0xc0184883) {
      if (param_2 == 0xc018482a) {
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
        if ((iVar3 == 0) && (iVar3 = FUN_ffffffff808a6620(param_5), iVar3 == 0))
        goto LAB_ffffffff808a6441;
        iVar3 = FUN_ffffffff80c755d0
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                           *(undefined8 *)(param_3 + 2),*(undefined8 *)(param_3 + 4));
      }
      else if (param_2 == 0xc0184852) {
        local_34 = 0;
        if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
        iVar3 = FUN_ffffffff808a7100(param_5,&local_34,param_3);
LAB_ffffffff808a6102:
        uVar5 = 1;
        if (local_34 != 0) goto LAB_ffffffff808a6458;
      }
      else if (param_2 == 0xc0184853) {
        local_34 = 0;
        if (param_3 != (int *)0x0) {
          iVar3 = FUN_ffffffff808a7310(param_5,&local_34,param_3);
          goto LAB_ffffffff808a6102;
        }
        goto LAB_ffffffff808a6448;
      }
    }
    else if (param_2 - 0xc0184883 < 2) goto switchD_ffffffff808a5157_caseD_8018487f;
  }
  else if ((long)param_2 < 0xc020487b) {
    if (param_2 == 0xc018488a) goto switchD_ffffffff808a5157_caseD_8018487f;
    if (param_2 == 0xc0204834) {
      if (param_3 == (int *)0x0) goto LAB_ffffffff808a6448;
      iVar3 = FUN_ffffffff80c78a80
                        (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),*param_3,
                         *(undefined8 *)(param_3 + 2),param_3[4],*(undefined8 *)(param_3 + 6));
    }
  }
  else if (param_2 == 0xc020487b) {
    if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
    iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
    if (iVar3 == 0) goto LAB_ffffffff808a6441;
    if (param_3[2] == 0) {
      if (param_3[5] == 0) {
        if (*param_3 == 0) {
          iVar3 = FUN_ffffffff80c7ac80
                            (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),param_3[1],
                             *(undefined8 *)(param_3 + 6));
        }
        else {
          iVar3 = FUN_ffffffff80c7add0();
        }
      }
      else {
        iVar3 = FUN_ffffffff80c7ab90
                          (*(undefined4 *)(*(long *)(param_5 + 8) + 0xbc),param_3[1],param_3[3],
                           param_3[4]);
      }
    }
    else {
      uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
      if (param_3[5] == 0) {
        iVar3 = FUN_ffffffff80c7af00(uVar1,param_3[1]);
      }
      else {
        iVar3 = FUN_ffffffff80c7ae30(uVar1,param_3[1],param_3[3]);
      }
    }
  }
  else if (param_2 == 0xc0284876) {
    if (param_3 == (int *)0x0) goto LAB_ffffffff808a6413;
    iVar3 = ucred_caps0_bit62(*(undefined8 *)(param_5 + 0x140));
    if (iVar3 == 0) goto LAB_ffffffff808a6441;
    if (param_3[6] == 0) {
      iVar3 = FUN_ffffffff80c7a1b0(*param_3,param_3[1],param_3[2],*(undefined8 *)(param_3 + 4));
    }
    else {
      iVar3 = FUN_ffffffff80c7a020();
    }
  }
  else if (param_2 == 0xc0484851) {
    local_34 = 0;
    if (param_3 != (int *)0x0) {
      iVar3 = FUN_ffffffff808a6f50(param_5,&local_34,param_3);
      goto LAB_ffffffff808a6102;
    }
    goto LAB_ffffffff808a6448;
  }
  uVar5 = 0;
  *(long *)(param_5 + 0x408) = (long)iVar3;
LAB_ffffffff808a6458:
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar5;
}

