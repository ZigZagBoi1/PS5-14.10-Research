// ioctl__a53io @ ffffffff807c4d10  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: B:func-arg | other evidence: a53io_ioctl (cdevsw) */

ulong ioctl__a53io(undefined8 param_1,long param_2,undefined8 *param_3,undefined4 param_4,
                  long param_5)

{
  undefined8 uVar1;
  undefined8 uVar2;
  code *pcVar3;
  long lVar4;
  char cVar5;
  int iVar6;
  uint uVar7;
  undefined4 *puVar8;
  void *__ptr;
  long lVar9;
  undefined8 *puVar10;
  long *plVar11;
  ulong uVar12;
  undefined8 *in_GS_OFFSET;
  ushort local_3e;
  undefined4 local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (param_2 < 0x80046101) {
    if (param_2 == 0x40046106) {
      uVar1 = *(undefined8 *)(param_5 + 0x140);
      iVar6 = FUN_ffffffff808117c0(uVar1);
      if ((((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
          (iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0)) ||
         ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
          (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))) {
        if (__stack_chk_guard == local_38) {
          uVar12 = FUN_ffffffff805acee0(param_3,(long)param_3 + 2);
          return uVar12;
        }
        goto LAB_ffffffff807c554a;
      }
    }
    else {
      if (param_2 != 0x40046107) {
LAB_ffffffff807c52e2:
        cVar5 = FUN_ffffffff80be3e40();
        if (cVar5 != '\0') {
          uVar7 = FUN_ffffffff80be3e60(param_1,param_2,param_3,param_4,param_5);
          uVar12 = (ulong)uVar7;
          if (uVar7 != 0x19) goto LAB_ffffffff807c5524;
        }
        iVar6 = FUN_ffffffff80d2f990();
        if (iVar6 != 0) {
          if (__stack_chk_guard == local_38) {
            uVar12 = FUN_ffffffff802c4e80(param_2,param_3);
            return uVar12;
          }
          goto LAB_ffffffff807c554a;
        }
        uVar12 = 0x19;
        goto LAB_ffffffff807c5524;
      }
      uVar1 = *(undefined8 *)(param_5 + 0x140);
      iVar6 = FUN_ffffffff808117c0(uVar1);
      if (((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
         ((iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0 ||
          ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
           (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))))) {
        local_3e = 0;
        puVar8 = (undefined4 *)FUN_ffffffff807b51d0();
        uVar7 = FUN_ffffffff8089a6e0(0x8e,1,puVar8,0x10000,0,0,0,0,0,0,&local_3c);
        if (uVar7 == 0) {
          uVar7 = FUN_ffffffff8089a660(local_3c,&local_3e,0,0);
          uVar12 = (ulong)uVar7;
          if (uVar7 == 0) {
            if (local_3e == 0) {
              uVar12 = 0;
              if (param_3 != (undefined8 *)0x0) {
                *(undefined4 *)param_3 = *puVar8;
              }
            }
            else {
              printf("%s: failed: %#x\n","a53io_ioc_scf_get_temperature");
              uVar12 = (ulong)local_3e;
            }
          }
          mtx_lock_flags(&DAT_ffffffff838c4cc0,0,0,0);
          for (puVar10 = DAT_ffffffff838c4cd0; puVar10 != (undefined8 *)0x0;
              puVar10 = (undefined8 *)puVar10[2]) {
            if ((undefined4 *)*puVar10 == puVar8) goto LAB_ffffffff807c54f0;
          }
        }
        else {
          uVar12 = (ulong)uVar7;
          mtx_lock_flags(&DAT_ffffffff838c4cc0,0,0,0);
          for (puVar10 = DAT_ffffffff838c4cd0; puVar10 != (undefined8 *)0x0;
              puVar10 = (undefined8 *)puVar10[2]) {
            if ((undefined4 *)*puVar10 == puVar8) goto LAB_ffffffff807c54f0;
          }
        }
        goto LAB_ffffffff807c5512;
      }
    }
  }
  else {
    switch(param_2) {
    case 0x80046101:
      uVar1 = *(undefined8 *)(param_5 + 0x140);
      iVar6 = FUN_ffffffff808117c0(uVar1);
      if ((((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
          (iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0)) ||
         ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
          (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))) {
        if (__stack_chk_guard == local_38) {
          uVar12 = FUN_ffffffff805acec0(*(undefined4 *)param_3);
          return uVar12;
        }
        goto LAB_ffffffff807c554a;
      }
      break;
    case 0x80046102:
      uVar1 = *(undefined8 *)(param_5 + 0x140);
      iVar6 = FUN_ffffffff808117c0(uVar1);
      if (((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
         ((iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0 ||
          ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
           (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))))) {
        if (__stack_chk_guard == local_38) {
          uVar12 = FUN_ffffffff805acf10(*(undefined4 *)param_3);
          return uVar12;
        }
        goto LAB_ffffffff807c554a;
      }
      break;
    case 0x80046103:
      uVar1 = *(undefined8 *)(param_5 + 0x140);
      iVar6 = FUN_ffffffff808117c0(uVar1);
      if ((((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
          (iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0)) ||
         ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
          (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))) {
        if (__stack_chk_guard == local_38) {
          uVar12 = a53io_enable_ctrlr();
          return uVar12;
        }
        goto LAB_ffffffff807c554a;
      }
      break;
    case 0x80046104:
      uVar1 = *(undefined8 *)(param_5 + 0x140);
      iVar6 = FUN_ffffffff808117c0(uVar1);
      if (((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
         ((iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0 ||
          ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
           (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))))) {
        lVar9 = eventhandler_find_list("storage_switch_start");
        if (lVar9 != 0) {
          iVar6 = *(int *)(lVar9 + 0xc);
          *(int *)(lVar9 + 0xc) = iVar6 + 1;
          plVar11 = *(long **)(lVar9 + 0x40);
          if (plVar11 != (long *)0x0) {
            do {
              if ((int)plVar11[2] != -1) {
                mtx_unlock_flags(lVar9 + 0x28,0,0,0);
                pcVar3 = (code *)plVar11[5];
                lVar4 = -(long)pcVar3;
                if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + lVar4) >> 3 | lVar4 << 0x3d)) {
                  acl_free(&DAT_ffffffff81d27970);
                }
                (*pcVar3)(plVar11[3]);
                mtx_lock_flags(lVar9 + 0x28,0,0);
              }
              plVar11 = (long *)*plVar11;
            } while (plVar11 != (long *)0x0);
            iVar6 = *(int *)(lVar9 + 0xc) + -1;
          }
          *(int *)(lVar9 + 0xc) = iVar6;
          if (iVar6 == 0) {
            eventhandler_prune_list(lVar9);
          }
          mtx_unlock_flags(lVar9 + 0x28,0,0,0);
        }
        uVar7 = a53io_retrieve_telemetry_counters(*(undefined4 *)param_3);
        uVar12 = (ulong)uVar7;
        lVar9 = eventhandler_find_list("storage_switch_end");
        if (lVar9 != 0) {
          iVar6 = *(int *)(lVar9 + 0xc);
          *(int *)(lVar9 + 0xc) = iVar6 + 1;
          plVar11 = *(long **)(lVar9 + 0x40);
          if (plVar11 != (long *)0x0) {
            do {
              if ((int)plVar11[2] != -1) {
                mtx_unlock_flags(lVar9 + 0x28,0,0,0);
                pcVar3 = (code *)plVar11[5];
                lVar4 = -(long)pcVar3;
                if (0x8ca < ((ulong)((long)&LAB_ffffffff8046d260 + lVar4) >> 3 | lVar4 << 0x3d)) {
                  acl_free(&DAT_ffffffff81d27990);
                }
                (*pcVar3)(plVar11[3]);
                mtx_lock_flags(lVar9 + 0x28,0,0);
              }
              plVar11 = (long *)*plVar11;
            } while (plVar11 != (long *)0x0);
            iVar6 = *(int *)(lVar9 + 0xc) + -1;
          }
          uVar12 = (ulong)uVar7;
          *(int *)(lVar9 + 0xc) = iVar6;
          if (iVar6 == 0) {
            eventhandler_prune_list(lVar9);
          }
          mtx_unlock_flags(lVar9 + 0x28,0,0,0);
        }
        goto LAB_ffffffff807c5524;
      }
      break;
    case 0x80046105:
      uVar1 = *(undefined8 *)(param_5 + 0x140);
      iVar6 = FUN_ffffffff808117c0(uVar1);
      if ((((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
          (iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0)) ||
         ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
          (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))) {
        if (__stack_chk_guard == local_38) {
          uVar12 = FUN_ffffffff805ad770(*(undefined4 *)param_3);
          return uVar12;
        }
        goto LAB_ffffffff807c554a;
      }
      break;
    default:
      if (param_2 == 0x80186111) {
        uVar1 = *(undefined8 *)(param_5 + 0x140);
        iVar6 = FUN_ffffffff808117c0(uVar1);
        if ((((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
            (iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0)) ||
           ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
            (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))) {
          __ptr = malloc(param_3[1]);
          uVar7 = FUN_ffffffff805ad310(*param_3,*(undefined4 *)(param_3 + 1),__ptr);
          uVar12 = (ulong)uVar7;
          if (uVar7 == 0) {
            uVar1 = param_3[1];
            uVar2 = param_3[2];
            copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
            uVar7 = copyout(__ptr,uVar2,uVar1);
LAB_ffffffff807c52cb:
            uVar12 = (ulong)uVar7;
          }
LAB_ffffffff807c52ce:
          free(__ptr);
          goto LAB_ffffffff807c5524;
        }
      }
      else {
        if (param_2 != 0x80186112) goto LAB_ffffffff807c52e2;
        uVar1 = *(undefined8 *)(param_5 + 0x140);
        iVar6 = FUN_ffffffff808117c0(uVar1);
        if (((iVar6 != 0) || (iVar6 = FUN_ffffffff80811790(uVar1), iVar6 != 0)) ||
           ((iVar6 = FUN_ffffffff808116e0(uVar1), iVar6 != 0 ||
            ((iVar6 = FUN_ffffffff80811f60(uVar1), iVar6 != 0 ||
             (iVar6 = FUN_ffffffff80811a50(uVar1), iVar6 != 0)))))) {
          __ptr = malloc(param_3[1]);
          uVar1 = param_3[1];
          uVar2 = param_3[2];
          copyin_e46cc0(*in_GS_OFFSET,"copyin",0);
          uVar7 = copyin(uVar2,__ptr,uVar1);
          uVar12 = (ulong)uVar7;
          if (uVar7 == 0) {
            uVar7 = vsc_write_dram(*param_3,*(undefined4 *)(param_3 + 1),__ptr);
            goto LAB_ffffffff807c52cb;
          }
          goto LAB_ffffffff807c52ce;
        }
      }
    }
  }
  uVar12 = 1;
  goto LAB_ffffffff807c5524;
LAB_ffffffff807c54f0:
  *(undefined4 *)(puVar10 + 1) = 0;
  DAT_ffffffff838c4cc8 = DAT_ffffffff838c4cc8 + 1;
  if (DAT_ffffffff838c4ce0 != 0) {
    wakeup(DAT_ffffffff838c4ce8);
  }
LAB_ffffffff807c5512:
  mtx_unlock_flags(&DAT_ffffffff838c4cc0,0,0,0);
LAB_ffffffff807c5524:
  if (__stack_chk_guard == local_38) {
    return uVar12;
  }
LAB_ffffffff807c554a:
  __stack_chk_fail();
                    /* WARNING: Does not return */
  pcVar3 = (code *)invalidInstructionException();
  (*pcVar3)();
}

