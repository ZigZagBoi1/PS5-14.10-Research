// ioctl__fttrm @ ffffffff805bf9a0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg */

undefined4
ioctl__fttrm(undefined8 param_1,undefined8 param_2,undefined4 *param_3,undefined8 param_4,
            undefined8 param_5)

{
  undefined4 uVar1;
  code *pcVar2;
  int iVar3;
  uint uVar4;
  byte *__s;
  undefined8 uVar5;
  undefined8 uVar6;
  byte *pbVar7;
  char *pcVar8;
  undefined8 *in_GS_OFFSET;
  undefined4 local_44;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_40 = 0xffffffffffffffff;
  if (param_3 == (undefined4 *)0x0) {
    local_44 = 0x16;
    goto LAB_ffffffff805bfecf;
  }
  iVar3 = FUN_ffffffff80aa9bf0(&local_40);
  if (iVar3 != 0) {
    printf("ERROR: %s(%d) sceSblFttrmSmStart() failed. ret=%d\n","fttrm_ioctl",0x85,iVar3);
    local_44 = 5;
    goto LAB_ffffffff805bfecf;
  }
  __s = malloc(0x4000);
  switch(param_2) {
  case 0xc0185301:
    uVar1 = *param_3;
    uVar4 = FUN_ffffffff80aaa390(param_5,uVar1);
    if (uVar4 != 0) {
      pcVar8 = "ERROR: %s(%d) sceSblFttrmSmIsPermittedSector() failed. ret=%d\n";
      uVar6 = 0x93;
      break;
    }
    bzero(__s,0x20);
    uVar4 = sceSblFttrmSmReadSector(local_40,&DAT_ffffffff83710e20,uVar1,__s);
    if (uVar4 != 0) {
      pcVar8 = "ERROR: %s(%d) sceSblFttrmSmReadSector() failed. ret=%d\n";
      uVar6 = 0x9a;
      break;
    }
    uVar6 = *(undefined8 *)(param_3 + 2);
    uVar5 = 0x20;
LAB_ffffffff805bfd8d:
    pbVar7 = __s;
LAB_ffffffff805bfd90:
    iVar3 = FUN_ffffffff805bff00(pbVar7,uVar6,uVar5);
    if (iVar3 != 0) goto LAB_ffffffff805bfd99;
LAB_ffffffff805bfda6:
    param_3[4] = 0;
    goto LAB_ffffffff805bfe85;
  case 0xc0185302:
    uVar1 = *param_3;
    uVar4 = FUN_ffffffff80aaa390(param_5,uVar1);
    if (uVar4 == 0) {
      iVar3 = FUN_ffffffff805bff50(*(undefined8 *)(param_3 + 2),__s);
      if (iVar3 != 0) {
LAB_ffffffff805bfd99:
        param_3[4] = 0x800f130c;
        goto LAB_ffffffff805bfe85;
      }
      uVar4 = sceSblFttrmSmWriteSector(local_40,&DAT_ffffffff83710e20,uVar1,__s);
      if (uVar4 == 0) goto LAB_ffffffff805bfda6;
      pcVar8 = "ERROR: %s(%d) sceSblFttrmSmWriteSector() failed. ret=%d\n";
      uVar6 = 0xb6;
    }
    else {
      pcVar8 = "ERROR: %s(%d) sceSblFttrmSmIsPermittedSector() failed. ret=%d\n";
      uVar6 = 0xac;
    }
    break;
  case 0xc0185303:
    uVar4 = FUN_ffffffff80aaa3e0(param_5);
    if (uVar4 == 0) {
      uVar4 = sceSblFttrmSmReadIduFlag(local_40,&DAT_ffffffff83710e20,__s);
      if (uVar4 == 0) {
        uVar6 = *(undefined8 *)(param_3 + 2);
        uVar5 = 1;
        goto LAB_ffffffff805bfd8d;
      }
      pcVar8 = "ERROR: %s(%d) sceSblFttrmSmReadIduFlag() failed. ret=%d\n";
      uVar6 = 0xc9;
    }
    else {
      pcVar8 = "ERROR: %s(%d) sceSblFttrmSmIsAllowedProcessToReadIduFlag() failed. ret=%d\n";
      uVar6 = 0xc3;
    }
    break;
  case 0xc0185304:
    uVar6 = *(undefined8 *)(param_3 + 2);
    local_44 = 0;
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar3 = copyin(uVar6,__s,1);
    if (iVar3 == 0) {
      if (*__s < 2) {
        uVar4 = FUN_ffffffff80aaa460(param_5,*__s);
        if (uVar4 == 0) {
          uVar4 = sceSblFttrmSmWriteIduFlag(local_40,&DAT_ffffffff83710e20,__s);
          if (uVar4 == 0) goto LAB_ffffffff805bfee8;
          pcVar8 = "ERROR: %s(%d) sceSblFttrmSmWriteIduFlag() failed. ret=%d\n";
          uVar6 = 0xeb;
        }
        else {
          pcVar8 = "ERROR: %s(%d) sceSblFttrmSmIsAllowedProcessToWriteIduFlag() failed. ret=%d\n";
          uVar6 = 0xe5;
        }
        break;
      }
      param_3[4] = 0x800f1316;
    }
    else {
      param_3[4] = 0x800f130c;
    }
    goto LAB_ffffffff805bfe8c;
  case 0xc0185305:
    uVar4 = FUN_ffffffff80aaa4a0(param_5);
    if (uVar4 == 0) {
      uVar4 = sceSblFttrmSmReadChassisVariantFlag
                        (local_40,&DAT_ffffffff83710e20,
                         (byte *)((ulong)(__s + 1) & 0xfffffffffffffffe));
      if (uVar4 == 0) {
        uVar6 = *(undefined8 *)(param_3 + 2);
        uVar5 = 2;
        pbVar7 = (byte *)((ulong)(__s + 1) & 0xfffffffffffffffe);
        goto LAB_ffffffff805bfd90;
      }
      pcVar8 = "ERROR: %s(%d) sceSblFttrmSmReadChassisVariantFlag() failed. ret=%d\n";
      uVar6 = 0xff;
    }
    else {
      pcVar8 = 
      "ERROR: %s(%d) sceSblFttrmSmIsAllowedProcessToReadChassisVariantFlag() failed. ret=%d\n";
      uVar6 = 0xf9;
    }
    break;
  case 0xc0185306:
    uVar6 = *(undefined8 *)(param_3 + 2);
    local_44 = 0;
    copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
    iVar3 = copyin(uVar6,(ulong)(__s + 1) & 0xfffffffffffffffe,2);
    if (iVar3 != 0) {
      param_3[4] = 0x800f130c;
      goto LAB_ffffffff805bfe8c;
    }
    uVar4 = FUN_ffffffff80aaa4c0(param_5);
    if (uVar4 == 0) {
      uVar4 = sceSblFttrmSmWriteChassisVariantFlag
                        (local_40,&DAT_ffffffff83710e20,(ulong)(__s + 1) & 0xfffffffffffffffe);
      if (uVar4 != 0) {
        pcVar8 = "ERROR: %s(%d) sceSblFttrmSmWriteChassisVariantFlag() failed. ret=%d\n";
        uVar6 = 0x11a;
        break;
      }
LAB_ffffffff805bfee8:
      local_44 = 0;
      param_3[4] = 0;
      goto LAB_ffffffff805bfe8c;
    }
    printf("ERROR: %s(%d) sceSblFttrmSmIsAllowedProcessToWriteChassisVariantFlag() failed. ret=%d\n"
           ,"fttrm_ioctl",0x114,uVar4);
    if (0xffffff00 < uVar4) goto LAB_ffffffff805bfe58;
    printf("ERROR: %s(%d) Not converted error:%d\n","convertError",0x37,uVar4);
    goto LAB_ffffffff805bfe81;
  default:
    printf("ERROR: %s(%d) no such cmd: %lu.\n","fttrm_ioctl",0x122,param_2);
    local_44 = 0xfffffffd;
    goto LAB_ffffffff805bfe8c;
  }
  printf(pcVar8,"fttrm_ioctl",uVar6,uVar4);
  if (uVar4 < 0xffffff01) {
    printf("ERROR: %s(%d) Not converted error:%d\n","convertError",0x37,uVar4);
  }
  else {
LAB_ffffffff805bfe58:
    uVar4 = -uVar4 | 0x800f1300;
  }
LAB_ffffffff805bfe81:
  param_3[4] = uVar4;
LAB_ffffffff805bfe85:
  local_44 = 0;
LAB_ffffffff805bfe8c:
  free(__s);
  iVar3 = sceSblFttrmSmExit(local_40,&DAT_ffffffff83710e20);
  if (iVar3 != 0) {
    printf("ERROR: %s(%d) sceSblFttrmSmExit() failed. ret=%d\n","fttrm_ioctl",299,iVar3);
  }
LAB_ffffffff805bfecf:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return local_44;
}

