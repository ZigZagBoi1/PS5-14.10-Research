// ip6_setpktopt @ ffffffff808419e0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
ip6_setpktopt(ulong param_1,byte *param_2,uint param_3,long param_4,long param_5,int param_6,
             int param_7,int param_8)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  undefined8 uVar4;
  long lVar5;
  long *plVar6;
  
  if (param_7 == 0 && param_6 == 0) {
    return 0x16;
  }
  iVar3 = (int)param_1;
  uVar4 = 0x2a;
  if (0xfffffff8 < iVar3 - 0x1aU && param_7 == 0) {
    return 0x2a;
  }
  if (param_6 != 0 && param_7 != 0) {
    switch(iVar3) {
    case 0x13:
      if (param_3 != 0x14) {
        return 0x16;
      }
      goto code_r0xffffffff80841d07;
    case 0x14:
      goto code_r0xffffffff80841c6e;
    case 0x15:
      goto code_r0xffffffff80841acd;
    case 0x16:
      goto code_r0xffffffff80841b4e;
    case 0x17:
      goto code_r0xffffffff80841a78;
    case 0x18:
      goto code_r0xffffffff80841bc2;
    default:
      goto LAB_ffffffff80841f16;
    }
  }
  switch(iVar3) {
  case 0x13:
  case 0x2e:
    if (param_3 != 0x14) {
      return 0x16;
    }
    if (iVar3 == 0x2e) {
      if ((((*(long *)(param_4 + 0x10) != 0) && (*(int *)(param_2 + 0x10) == 0)) &&
          ((*(int *)param_2 == 0 && ((*(int *)(param_2 + 4) == 0 && (*(int *)(param_2 + 8) == 0)))))
          ) && (*(int *)(param_2 + 0xc) == 0)) {
        free(*(long *)(param_4 + 0x10),&M_IP6OPT);
        *(undefined8 *)(param_4 + 0x10) = 0;
        break;
      }
      if (((param_6 != 0) && (param_8 == 6)) && (param_7 == 0)) {
        if (*(int *)param_2 != 0) {
          return 0x16;
        }
        if (*(int *)(param_2 + 4) != 0) {
          return 0x16;
        }
        if (*(int *)(param_2 + 8) != 0) {
          return 0x16;
        }
        if (*(int *)(param_2 + 0xc) != 0) {
          return 0x16;
        }
      }
    }
code_r0xffffffff80841d07:
    if (*param_2 == 0xff) {
      return 0x16;
    }
    uVar2 = *(uint *)(param_2 + 0x10);
    if (uRamffffffff837776e0 < uVar2) {
      return 6;
    }
    if (uVar2 != 0) {
      lVar5 = func_0xffffffff806c2c80((short)uVar2);
      if (lVar5 == 0) {
        return 6;
      }
      if (*(long *)(lVar5 + 0x3b8) == 0) {
        return 0x32;
      }
      if ((*(byte *)(*(long *)(*(long *)(lVar5 + 0x3b8) + 0x10) + 0x14) & 8) != 0) {
        return 0x32;
      }
      if (((*(int *)param_2 != 0) || (*(int *)(param_2 + 4) != 0)) ||
         ((*(int *)(param_2 + 8) != 0 || (*(int *)(param_2 + 0xc) != 0)))) {
        func_0xffffffff80daced0(param_2,lVar5,0);
        lVar5 = func_0xffffffff80ca8f00(lVar5,param_2);
        if (lVar5 == 0) {
          return 0x31;
        }
        func_0xffffffff806c3fa0(lVar5);
      }
    }
    lVar5 = *(long *)(param_4 + 0x10);
    if (lVar5 == 0) {
      lVar5 = malloc(0x14,&M_IP6OPT,1);
      *(long *)(param_4 + 0x10) = lVar5;
      if (lVar5 == 0) {
        return 0x37;
      }
    }
    param_3 = 0x14;
    goto code_r0xffffffff80841fe6;
  case 0x14:
  case 0x2f:
    if (iVar3 == 0x2f && param_6 != 0) {
      return 0x2a;
    }
code_r0xffffffff80841c6e:
    if (param_3 != 4) {
      return 0x16;
    }
    if (*(int *)param_2 - 0x100U < 0xfffffeff) {
      return 0x16;
    }
    *(int *)(param_4 + 8) = *(int *)param_2;
    break;
  case 0x15:
  case 0x30:
code_r0xffffffff80841acd:
    if ((param_5 != 0) && (uVar4 = func_0xffffffff80d07800(param_5,0x1f9,0), (int)uVar4 != 0)) {
      return uVar4;
    }
    if (param_3 != 0) {
      if (param_3 < 0x10) {
        return 0x16;
      }
      if ((int)param_3 < (int)(uint)*param_2) {
        return 0x16;
      }
      if (param_2[1] != 0x1c) {
        return 0x2f;
      }
      if (*param_2 != 0x1c) {
        return 0x16;
      }
      if (*(int *)(param_2 + 8) == 0) {
        if (((*(int *)(param_2 + 0xc) == 0) && (*(int *)(param_2 + 0x10) == 0)) &&
           (*(int *)(param_2 + 0x14) == 0)) {
          return 0x16;
        }
      }
      else if ((char)*(int *)(param_2 + 8) == -1) {
        return 0x16;
      }
      uVar4 = func_0xffffffff80dacc80(param_2,1);
      if ((int)uVar4 != 0) {
        return uVar4;
      }
      ip6_clearpktopts(param_4,0x30);
      lVar5 = malloc(*param_2,&M_IP6OPT,1);
      *(long *)(param_4 + 0x18) = lVar5;
      if (lVar5 == 0) {
        return 0x37;
      }
      param_3 = (uint)*param_2;
      goto code_r0xffffffff80841fe6;
    }
    ip6_clearpktopts(param_4,0x30);
    break;
  case 0x16:
  case 0x31:
code_r0xffffffff80841b4e:
    if ((param_5 != 0) && (uVar4 = func_0xffffffff80d07800(param_5,0x1f9,0), (int)uVar4 != 0)) {
      return uVar4;
    }
    if (param_3 == 1) {
      return 0x16;
    }
    if (param_3 == 0) {
      if (param_4 == 0) {
        return 0;
      }
      if (*(long *)(param_4 + 0x60) != 0) {
        free(*(long *)(param_4 + 0x60),&M_IP6OPT);
      }
      *(undefined8 *)(param_4 + 0x60) = 0;
      return 0;
    }
    if (param_3 != (uint)param_2[1] * 8 + 8) {
      return 0x16;
    }
    if (param_4 != 0) {
      if (*(long *)(param_4 + 0x60) != 0) {
        free(*(long *)(param_4 + 0x60),&M_IP6OPT);
      }
      *(undefined8 *)(param_4 + 0x60) = 0;
    }
    lVar5 = malloc(param_3,&M_IP6OPT,1);
    *(long *)(param_4 + 0x60) = lVar5;
joined_r0xffffffff80841c4c:
    if (lVar5 == 0) {
      return 0x37;
    }
code_r0xffffffff80841fe6:
    bcopy(param_2,lVar5,param_3);
    break;
  case 0x17:
  case 0x23:
  case 0x32:
code_r0xffffffff80841a78:
    if ((param_5 != 0) && (uVar4 = func_0xffffffff80d07800(param_5,0x1f9,0), (int)uVar4 != 0)) {
      return uVar4;
    }
    if (param_3 == 1) {
      return 0x16;
    }
    if (param_3 != 0) {
      if (param_3 != (uint)param_2[1] * 8 + 8) {
        return 0x16;
      }
      if (iVar3 == 0x32) {
code_r0xffffffff80841e5a:
        plVar6 = (long *)(param_4 + 0xb8);
      }
      else {
        if (iVar3 != 0x23) {
          if (iVar3 != 0x17) {
            plVar6 = (long *)0x0;
            goto code_r0xffffffff80841fb0;
          }
          if (*(long *)(param_4 + 0x70) != 0) goto code_r0xffffffff80841e5a;
        }
        plVar6 = (long *)(param_4 + 0x68);
      }
code_r0xffffffff80841fb0:
      ip6_clearpktopts(param_4,param_1 & 0xffffffff);
      lVar5 = malloc(param_3,&M_IP6OPT,1);
      *plVar6 = lVar5;
      goto joined_r0xffffffff80841c4c;
    }
    ip6_clearpktopts(param_4,param_1);
    break;
  case 0x18:
  case 0x33:
code_r0xffffffff80841bc2:
    if (param_3 != 0) {
      if (param_3 < 4) {
        return 0x16;
      }
      bVar1 = param_2[1];
      if (param_3 != (uint)bVar1 * 8 + 8) {
        return 0x16;
      }
      if ((bVar1 & 1) != 0) {
        return 0x16;
      }
      if (bVar1 == 0) {
        return 0x16;
      }
      if (param_2[2] != 0) {
        return 0x16;
      }
      if (bVar1 >> 1 != param_2[3]) {
        return 0x16;
      }
      ip6_clearpktopts(param_4,0x33);
      lVar5 = malloc(param_3,&M_IP6OPT,1);
      *(long *)(param_4 + 0x70) = lVar5;
      goto joined_r0xffffffff80841c4c;
    }
    ip6_clearpktopts(param_4,0x33);
    break;
  default:
    goto LAB_ffffffff80841f16;
  case 0x2a:
    if (param_3 != 4) {
      return 0x16;
    }
    if (*(int *)param_2 - 2U < 0xfffffffd) {
      return 0x16;
    }
    *(int *)(param_4 + 0xc4) = *(int *)param_2;
    break;
  case 0x3d:
    if (param_3 != 4) {
      return 0x16;
    }
    if (*(int *)param_2 - 0x100U < 0xfffffeff) {
      return 0x16;
    }
    *(int *)(param_4 + 0xc0) = *(int *)param_2;
    break;
  case 0x3e:
    if (param_3 != 4) {
      return 0x16;
    }
    if ((param_8 == 6) || (*(int *)param_2 == 0)) {
      *(byte *)(param_4 + 0xcc) = *(byte *)(param_4 + 0xcc) & 0xfb;
    }
    else {
      *(byte *)(param_4 + 0xcc) = *(byte *)(param_4 + 0xcc) | 4;
    }
    break;
  case 0x3f:
    if (param_3 != 4) {
      return 0x16;
    }
    if (*(int *)param_2 - 2U < 0xfffffffd) {
      return 0x16;
    }
    *(int *)(param_4 + 200) = *(int *)param_2;
  }
  uVar4 = 0;
LAB_ffffffff80841f16:
  return uVar4;
}

