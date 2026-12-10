// ioctl__qafutkn @ ffffffff80bee090  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8 ioctl__qafutkn(undefined8 param_1,undefined8 param_2,long param_3)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  long *plVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  ulong *in_GS_OFFSET;
  long local_368 [4];
  undefined8 local_348;
  undefined8 local_340;
  undefined8 local_338;
  undefined1 local_330 [16];
  undefined1 local_320 [752];
  long local_30;
  
  local_30 = __stack_chk_guard;
  sx_xlock(&DAT_ffffffff83de96a0,0,0,0);
  uVar7 = 0xfffffffd;
  switch(param_2) {
  case 0x43045101:
    iVar2 = FUN_ffffffff80bee4f0(param_3,1);
    break;
  case 0x43045102:
    iVar2 = FUN_ffffffff80bee4f0(param_3,2);
    break;
  case 0x43045103:
  case 0x43045108:
  case 0x43045109:
  case 0x4304510a:
    goto switchD_ffffffff80bee0ea_caseD_43045103;
  case 0x43045104:
    local_340 = 0;
    local_348 = 0;
    memcpy(&local_348,&DAT_ffffffff81c94078,0x10);
    iVar3 = FUN_ffffffff80679820(&local_338);
    iVar2 = 0x426;
    if (iVar3 == 0) break;
    iVar2 = FUN_ffffffff80679880(&local_338,&local_348,0x10);
    if (iVar2 == 0) {
      iVar2 = 0x426;
      break;
    }
    iVar3 = FUN_ffffffff80679990(local_368,&local_338);
    iVar2 = 0x426;
    if (iVar3 == 0) break;
    plVar5 = local_368;
    uVar7 = 0x20;
    goto LAB_ffffffff80bee236;
  case 0x43045105:
    plVar5 = (long *)&DAT_ffffffff81c94098;
    goto LAB_ffffffff80bee231;
  case 0x43045106:
    lVar4 = 0;
    do {
      local_330[lVar4 + -8] = 0xff;
      lVar4 = lVar4 + 1;
    } while (lVar4 != 0x300);
    iVar2 = FUN_ffffffff80d90d30(4,0x400,0x300,&local_338);
    break;
  case 0x43045107:
    local_368[0] = -1;
    bzero(&local_338,0x80);
    iVar2 = sceSblServiceSpawn("80021008",0,0,0,0,1,local_368);
    if (iVar2 == 0) {
      local_338 = 3;
      memcpy(local_330,&DAT_ffffffff81c941f4,0x10);
      iVar3 = sceSblServiceMailbox(local_368[0],&local_338);
      if (iVar3 == 0 && local_338._4_4_ == 0) {
        memcpy(param_3,local_320,0x30);
        iVar2 = 0;
      }
      else {
LAB_ffffffff80bee465:
        iVar2 = local_338._4_4_;
        if (iVar3 != 0) {
          iVar2 = iVar3;
        }
      }
    }
    goto LAB_ffffffff80bee46a;
  case 0x4304510b:
    plVar5 = (long *)&DAT_ffffffff81c94100;
LAB_ffffffff80bee231:
    uVar7 = 0x40;
LAB_ffffffff80bee236:
    memcpy(param_3,plVar5,uVar7);
    iVar2 = 0;
    break;
  default:
    switch(param_2) {
    case 0xc3045103:
      uVar6 = 0x400;
      uVar7 = 0x300;
      goto LAB_ffffffff80bee304;
    default:
      goto switchD_ffffffff80bee0ea_caseD_43045103;
    case 0xc3045108:
      local_368[0] = -1;
      bzero(&local_338,0x80);
      iVar2 = sceSblServiceSpawn("80021008",0,0,0,0,1,local_368);
      if (iVar2 == 0) {
        local_338 = 4;
        memcpy(local_330,&DAT_ffffffff81c941f4,0x10);
        memcpy(local_320,param_3,0x30);
        iVar2 = sceSblServiceMailbox(local_368[0],&local_338);
        if (iVar2 == 0) {
          iVar2 = local_338._4_4_;
        }
      }
      break;
    case 0xc3045109:
      uVar6 = 0xc40;
      uVar7 = 0x30;
LAB_ffffffff80bee304:
      iVar2 = FUN_ffffffff80d90d30(4,uVar6,uVar7,param_3);
      goto LAB_ffffffff80bee482;
    case 0xc304510a:
      local_368[0] = -1;
      bzero(&local_338,0x80);
      iVar2 = sceSblServiceSpawn("80021008",0,0,0,0,1,local_368);
      if (iVar2 == 0) {
        local_338 = 5;
        memcpy(local_330,&DAT_ffffffff81c941f4,0x10);
        iVar3 = sceSblServiceMailbox(local_368[0],&local_338);
        if (iVar3 != 0 || local_338._4_4_ != 0) goto LAB_ffffffff80bee465;
        iVar2 = FUN_ffffffff80d90d30(4,0xc40,0x30,local_320);
      }
    }
LAB_ffffffff80bee46a:
    if (local_368[0] != -1) {
      FUN_ffffffff80bee5f0();
    }
  }
LAB_ffffffff80bee482:
  uVar7 = 0;
  *(int *)(param_3 + 0x300) = iVar2;
switchD_ffffffff80bee0ea_caseD_43045103:
  if ((DAT_ffffffff83de96b8 & 0xfffffffffffffff1) == *in_GS_OFFSET) {
    sx_xunlock();
  }
  else {
    sx_sunlock(&DAT_ffffffff83de96a0,0,0);
  }
  if (__stack_chk_guard != local_30) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return uVar7;
}

