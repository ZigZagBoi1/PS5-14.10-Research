// ioctl__hmd_cmd @ ffffffff80c18f70  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__hmd_cmd(undefined8 param_1,long param_2,undefined8 *param_3,undefined8 param_4,long param_5)

{
  undefined4 uVar1;
  code *pcVar2;
  long lVar3;
  int iVar4;
  
  lVar3 = __stack_chk_guard;
  uVar1 = *(undefined4 *)(*(long *)(param_5 + 8) + 0xbc);
  iVar4 = -0x7eeefefd;
  if (param_2 < 0x8008a00d) {
    if (param_2 < 0x8001a01c) {
      switch(param_2) {
      case 0x2000a00e:
        iVar4 = FUN_ffffffff80d3b3d0();
        break;
      case 0x2000a00f:
        iVar4 = FUN_ffffffff80d3b430();
        break;
      case 0x2000a01f:
        iVar4 = FUN_ffffffff80d3a830();
        break;
      case 0x2000a030:
        iVar4 = FUN_ffffffff80d3d1c0();
        break;
      case 0x2000a031:
        iVar4 = FUN_ffffffff80d39eb0(uVar1);
      }
      goto switchD_ffffffff80c18fd8_caseD_8008a00e;
    }
    switch(param_2) {
    case 0x8001a01c:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3a560(*(undefined1 *)param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8001a01d:
    case 0x8001a01e:
    case 0x8001a01f:
    case 0x8001a020:
    case 0x8001a022:
    case 0x8001a023:
    case 0x8001a024:
    case 0x8001a025:
    case 0x8001a026:
    case 0x8001a027:
    case 0x8001a028:
    case 0x8001a02b:
    case 0x8001a02c:
    case 0x8001a02e:
    case 0x8001a02f:
    case 0x8001a030:
    case 0x8001a031:
    case 0x8001a032:
    case 0x8001a033:
    case 0x8001a034:
    case 0x8001a035:
    case 0x8001a036:
    case 0x8001a037:
    case 0x8001a038:
    case 0x8001a039:
    case 0x8001a03a:
    case 0x8001a03b:
    case 0x8001a03c:
    case 0x8001a03d:
    case 0x8001a03e:
    case 0x8001a03f:
    case 0x8001a040:
    case 0x8001a041:
    case 0x8001a042:
    case 0x8001a043:
    case 0x8001a044:
    case 0x8001a045:
    case 0x8001a046:
    case 0x8001a047:
    case 0x8001a048:
    case 0x8001a049:
    case 0x8001a04a:
    case 0x8001a04b:
    case 0x8001a04c:
    case 0x8001a04d:
    case 0x8001a04e:
    case 0x8001a04f:
      goto switchD_ffffffff80c18fd8_caseD_8008a00e;
    case 0x8001a021:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3bee0(*(undefined1 *)param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8001a029:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3ca80(*(undefined1 *)param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8001a02a:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3c6b0(uVar1,*(undefined1 *)param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8001a02d:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = ref_hmd_usleep(*(undefined1 *)param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8001a050:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3a930(uVar1,*(undefined1 *)param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8001a051:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3cbb0(*(undefined1 *)param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    default:
      if (param_2 == 0x8004a015) {
        if (param_3 != (undefined8 *)0x0) {
          iVar4 = FUN_ffffffff80d3c4e0(*(undefined4 *)param_3);
          goto switchD_ffffffff80c18fd8_caseD_8008a00e;
        }
      }
      else {
        if (param_2 != 0x8004a023) goto switchD_ffffffff80c18fd8_caseD_8008a00e;
        if (param_3 != (undefined8 *)0x0) {
          iVar4 = 0;
          if (DAT_ffffffff83df41b0 == '\x01') {
            iVar4 = FUN_ffffffff80d3dc60(*(undefined4 *)param_3);
          }
          goto switchD_ffffffff80c18fd8_caseD_8008a00e;
        }
      }
    }
  }
  else if (param_2 < 0x8010a00a) {
    switch(param_2) {
    case 0x8008a00d:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3b810(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    default:
      goto switchD_ffffffff80c18fd8_caseD_8008a00e;
    case 0x8008a011:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3d6f0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a012:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3d7b0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a013:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3d870(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a014:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3c2e0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a016:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3d980(*(undefined4 *)param_3,*(undefined4 *)((long)param_3 + 4));
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a018:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3c780(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a01b:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3bae0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a01d:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3bbe0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a020:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3bce0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a022:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3c0b0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a024:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3a4a0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a026:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3bde0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a027:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3c650(*(undefined4 *)param_3,*(undefined4 *)((long)param_3 + 4));
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a028:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3c970(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a02b:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3cd10(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a02c:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3d5c0(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a02e:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3d460(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8008a02f:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3d010(*param_3);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
    }
  }
  else {
    switch(param_2) {
    case 0x8010a00a:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3b490(uVar1,*param_3,*(undefined4 *)(param_3 + 1));
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8010a00b:
    case 0x8010a00c:
    case 0x8010a00d:
    case 0x8010a00e:
    case 0x8010a00f:
    case 0x8010a010:
    case 0x8010a011:
    case 0x8010a012:
    case 0x8010a013:
    case 0x8010a014:
    case 0x8010a015:
    case 0x8010a016:
    case 0x8010a018:
    case 0x8010a01b:
    case 0x8010a01c:
    case 0x8010a01d:
    case 0x8010a01e:
    case 0x8010a01f:
    case 0x8010a020:
    case 0x8010a021:
    case 0x8010a022:
    case 0x8010a023:
    case 0x8010a024:
      goto switchD_ffffffff80c18fd8_caseD_8008a00e;
    case 0x8010a017:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3db80(*(undefined4 *)param_3,param_3[1]);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8010a019:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3c840(*param_3,param_3[1]);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8010a01a:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3a1e0(uVar1,*param_3,param_3[1]);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    case 0x8010a025:
      if (param_3 != (undefined8 *)0x0) {
        iVar4 = FUN_ffffffff80d3a420(*param_3,param_3[1]);
        goto switchD_ffffffff80c18fd8_caseD_8008a00e;
      }
      break;
    default:
      if (param_2 == 0x8014a01e) {
        if (param_3 != (undefined8 *)0x0) {
          iVar4 = FUN_ffffffff80d3a6d0();
          goto switchD_ffffffff80c18fd8_caseD_8008a00e;
        }
      }
      else {
        if (param_2 != 0x8018a010) goto switchD_ffffffff80c18fd8_caseD_8008a00e;
        if (param_3 != (undefined8 *)0x0) {
          iVar4 = FUN_ffffffff80d3b970(*param_3,*(undefined4 *)(param_3 + 1),param_3[2]);
          goto switchD_ffffffff80c18fd8_caseD_8008a00e;
        }
      }
    }
  }
  iVar4 = -0x7eeefff7;
switchD_ffffffff80c18fd8_caseD_8008a00e:
  *(long *)(param_5 + 0x408) = (long)iVar4;
  if (__stack_chk_guard != lVar3) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return 0;
}

