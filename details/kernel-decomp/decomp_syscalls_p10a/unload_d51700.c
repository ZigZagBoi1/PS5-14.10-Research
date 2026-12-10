// unload_d51700 @ ffffffff80d51700  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: A:message-prefix */

undefined8 unload_d51700(undefined8 *param_1,undefined8 *param_2)

{
  ulong *puVar1;
  byte bVar2;
  code *pcVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  undefined8 *puVar7;
  long lVar8;
  long lVar9;
  ulong uVar10;
  ulong uVar11;
  ulong uVar12;
  ulong uVar13;
  long lVar14;
  long lVar15;
  ulong uVar16;
  ulong uVar17;
  uint *puVar18;
  int iVar19;
  char *pcVar20;
  long lVar21;
  long lVar22;
  undefined8 *puVar23;
  undefined4 uVar24;
  long *plVar25;
  ulong uVar26;
  uint uVar27;
  long *in_GS_OFFSET;
  undefined8 in_stack_ffffffffffffff48;
  undefined4 uVar28;
  long local_80;
  int local_4c;
  undefined8 *local_48;
  undefined8 *local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar6 = 3;
  if (param_2 == (undefined8 *)0x0) goto LAB_ffffffff80d5201e;
  if (*(int *)(param_2 + 4) == 1) {
    unref_dag(param_1,param_2);
    plVar25 = param_2 + 0x1a;
    do {
      plVar25 = (long *)*plVar25;
      if (plVar25 == (long *)0x0) goto LAB_ffffffff80d51fed;
    } while (*(short *)((long)plVar25 + 0xe) != 0);
    uVar26 = (ulong)*(uint *)(plVar25 + 1);
    if (uVar26 < *(ulong *)(param_2[0x29] + 0x40)) {
      lVar21 = uVar26 + *(long *)(param_2[0x29] + 0x38);
      if (lVar21 == 0) goto LAB_ffffffff80d51fed;
      iVar4 = FUN_ffffffff80d56bf0(param_1,3);
      if (iVar4 == 0) {
        puVar23 = (undefined8 *)*param_1;
LAB_ffffffff80d517f8:
        if (puVar23 != (undefined8 *)0x0) {
          if (puVar23 != param_2) {
            for (puVar7 = (undefined8 *)puVar23[0x1a]; puVar7 != (undefined8 *)0x0;
                puVar7 = (undefined8 *)*puVar7) {
              if (*(short *)((long)puVar7 + 0xe) != 0) {
                if ((ulong)*(uint *)(puVar7 + 1) < *(ulong *)(puVar23[0x29] + 0x40)) {
                  lVar22 = (ulong)*(uint *)(puVar7 + 1) + *(long *)(puVar23[0x29] + 0x38);
                  if ((lVar22 != 0) && (iVar4 = strcmp(lVar22,lVar21), iVar4 == 0)) {
                    puVar7 = param_2 + 0x1a;
                    goto LAB_ffffffff80d51876;
                  }
                }
                else {
                  FUN_ffffffff80d4aa10
                            ("obj_get_str",0x279c,"ERROR",
                             "offset=%lx is out of range of string table of %s.\n");
                }
              }
            }
          }
          goto LAB_ffffffff80d517f4;
        }
LAB_ffffffff80d523d3:
        iVar4 = FUN_ffffffff80d56bf0(param_1,1);
        if (iVar4 != 0) {
          FUN_ffffffff80d4aa10
                    ("dynlib_unlink_imported_symbols",0x1dbe,"ERROR",
                     "failed to make RELRO segment read-only.\n");
        }
      }
    }
    else {
      FUN_ffffffff80d4aa10
                ("obj_get_str",0x279c,"ERROR","offset=%lx is out of range of string table of %s.\n",
                 uVar26,param_2[1]);
LAB_ffffffff80d51fed:
      FUN_ffffffff80d4aa10
                ("dynlib_unlink_imported_symbols",0x1d7e,"ERROR","Mod name == NULL (%p)\n",param_2);
    }
    unload_object(param_1,param_2);
  }
  else {
    if (*(int *)(param_2 + 4) == 0) {
      FUN_ffffffff80d4aa10("dlcheck",0xc39,"ERROR","Invalid shared object handle %lx\n",param_2[5]);
      uVar6 = 3;
      goto LAB_ffffffff80d5201e;
    }
    unref_dag(param_1,param_2);
  }
  uVar6 = 0;
LAB_ffffffff80d5201e:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar6;
  while (*(short *)((long)puVar7 + 0xe) != 0) {
LAB_ffffffff80d51876:
    puVar7 = (undefined8 *)*puVar7;
    if (puVar7 == (undefined8 *)0x0) goto LAB_ffffffff80d518c1;
  }
  if ((ulong)*(uint *)(puVar7 + 1) < *(ulong *)(param_2[0x29] + 0x40)) {
    lVar14 = (ulong)*(uint *)(puVar7 + 1) + *(long *)(param_2[0x29] + 0x38);
  }
  else {
    FUN_ffffffff80d4aa10
              ("obj_get_str",0x279c,"ERROR","offset=%lx is out of range of string table of %s.\n");
LAB_ffffffff80d518c1:
    lVar14 = 0;
  }
  lVar8 = puVar23[0xc];
  lVar15 = puVar23[0x29];
  lVar9 = puVar23[0xb];
  if (puVar23[0xb] == 0) {
    lVar9 = lVar8;
  }
  if ((*(long *)(lVar15 + 0x60) != 0) &&
     (plVar25 = *(long **)(lVar15 + 0x58), plVar25 != (long *)0x0)) {
    uVar11 = *(long *)(lVar8 + 0x10) + *(long *)(lVar8 + 8);
    uVar26 = *(ulong *)(lVar9 + 8);
    uVar17 = 0;
    do {
      uVar10 = (ulong)(long)(int)uVar17 >> 6;
      if ((*(ulong *)(puVar23[0x28] + uVar10 * 8) >> (uVar17 & 0x3f) & 1) == 0)
      goto switchD_ffffffff80d51a38_caseD_0;
      uVar12 = (ulong)*(uint *)((long)plVar25 + 0xc);
      if ((*(byte *)(param_1 + 0x28) & 0x40) != 0) {
        lVar8 = *(long *)(lVar15 + 0x28);
        uVar16 = (ulong)*(uint *)(lVar8 + uVar12 * 0x18);
        if (uVar16 < *(ulong *)(lVar15 + 0x40)) {
          lVar15 = uVar16 + *(long *)(lVar15 + 0x38);
        }
        else {
          FUN_ffffffff80d4aa10
                    ("obj_get_str",0x279c,"ERROR",
                     "offset=%lx is out of range of string table of %s.\n");
          lVar15 = 0;
        }
        lVar15 = FUN_ffffffff80d59460(puVar23,lVar15);
        bVar2 = *(byte *)(lVar8 + uVar12 * 0x18 + 4);
        if ((((0xf < bVar2) && ((bVar2 & 0xf) != 3)) && (lVar15 != 0)) &&
           (iVar4 = strcmp(lVar14,lVar15), iVar4 == 0)) goto LAB_ffffffff80d51a08;
        goto switchD_ffffffff80d51a38_caseD_0;
      }
      lVar8 = ref_find_symdef(param_1,uVar12,puVar23,&local_40);
      if ((lVar8 == 0) || (local_40 != param_2)) goto switchD_ffffffff80d51a38_caseD_0;
LAB_ffffffff80d51a08:
      uVar28 = (undefined4)((ulong)in_stack_ffffffffffffff48 >> 0x20);
      uVar27 = *(uint *)(plVar25 + 1);
      if (0x17 < uVar27) {
switchD_ffffffff80d51a38_caseD_3:
        uVar6 = puVar23[1];
        FUN_ffffffff80d4aa10
                  ("dynlib_unlink_non_plt_reloc_each",0x1ea5,"ERROR",
                   "rela=%d(%p) in obj=%s(%p) has unsupported relocation type %u in non-PLT relocations\n"
                   ,uVar17,plVar25,uVar6,puVar23,uVar27);
        uVar28 = (undefined4)((ulong)uVar6 >> 0x20);
        goto LAB_ffffffff80d5237d;
      }
      uVar13 = 1L << (uVar17 & 0x3f);
      uVar12 = puVar23[6];
      uVar16 = *plVar25 + uVar12;
      switch(uVar27) {
      case 0:
        break;
      case 1:
      case 6:
      case 8:
      case 0x12:
        local_48 = (undefined8 *)0x840000000;
        if ((uVar16 < uVar26) || (uVar11 < uVar16 + 8)) {
          if (((*(byte *)((long)puVar23 + 0x11c) & 2) != 0) &&
             ((uVar12 <= uVar16 && (uVar16 + 8 <= uVar11)))) {
            iVar4 = FUN_ffffffff80d59850(&local_48,uVar16,8);
            goto LAB_ffffffff80d51b1f;
          }
LAB_ffffffff80d5209d:
          local_4c = 0;
          if (((*(long *)(*in_GS_OFFSET + 8) == 0) ||
              (iVar4 = FUN_ffffffff80748130(*(long *)(*in_GS_OFFSET + 8) + 0x490,0x4e,&local_4c),
              iVar4 != 0)) || (local_4c == 0)) {
            FUN_ffffffff80d4aa10("relocate_hairly_64",0x17e8,"ERROR","C: sz %ld\n",8);
          }
          else {
            FUN_ffffffff80d2c550
                      (0,0,"[rtld] <%d> ERROR %u:C: sz %ld\n",
                       *(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),0x17e8,8);
          }
        }
        else {
          copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
          iVar4 = copyout(&local_48,uVar16,8);
LAB_ffffffff80d51b1f:
          uVar28 = (undefined4)((ulong)in_stack_ffffffffffffff48 >> 0x20);
          if (iVar4 == 0) goto LAB_ffffffff80d51c1b;
          if (iVar4 == 8) goto LAB_ffffffff80d5209d;
        }
        local_4c = 0;
        if (((*(long *)(*in_GS_OFFSET + 8) == 0) ||
            (iVar4 = FUN_ffffffff80748130(*(long *)(*in_GS_OFFSET + 8) + 0x490,0x4e,&local_4c),
            iVar4 != 0)) || (local_4c == 0)) {
          FUN_ffffffff80d4aa10
                    ("dynlib_unlink_non_plt_reloc_each",0x1e50,"ERROR","C: type %d offset 0x%lx\n",
                     (int)plVar25[1],*plVar25);
        }
        else {
          lVar14 = *plVar25;
          FUN_ffffffff80d2c550
                    (0,0,"[rtld] <%d> ERROR %u:C: type %d offset 0x%lx\n",
                     *(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),0x1e50,(int)plVar25[1],
                     lVar14);
          uVar28 = (undefined4)((ulong)lVar14 >> 0x20);
        }
        uVar24 = 8;
        goto LAB_ffffffff80d52387;
      case 2:
      case 0x17:
        local_4c = 0x40000000;
        if ((uVar16 < uVar26) || (uVar11 < uVar16 + 4)) {
          if ((((*(byte *)((long)puVar23 + 0x11c) & 2) != 0) && (uVar12 <= uVar16)) &&
             (uVar16 + 4 <= uVar11)) {
            iVar4 = FUN_ffffffff80d59850(&local_4c,uVar16,4);
            goto LAB_ffffffff80d51c0f;
          }
LAB_ffffffff80d521e8:
          local_48 = (undefined8 *)((ulong)local_48 & 0xffffffff00000000);
          if (((*(long *)(*in_GS_OFFSET + 8) == 0) ||
              (iVar4 = FUN_ffffffff80748130(*(long *)(*in_GS_OFFSET + 8) + 0x490,0x4e,&local_48),
              iVar4 != 0)) || ((int)local_48 == 0)) {
            FUN_ffffffff80d4aa10("relocate_hairly_32",0x181c,"ERROR","C: sz %ld\n",4);
          }
          else {
            FUN_ffffffff80d2c550
                      (0,0,"[rtld] <%d> ERROR %u:C: sz %ld\n",
                       *(undefined4 *)(*(long *)(*in_GS_OFFSET + 8) + 0xbc),0x181c,4);
          }
LAB_ffffffff80d522e2:
          pcVar20 = "copyout() failed. where=0x%lx #2\n";
          uVar6 = 0x1e62;
          goto LAB_ffffffff80d52376;
        }
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar4 = copyout(&local_4c,uVar16,4);
LAB_ffffffff80d51c0f:
        uVar28 = (undefined4)((ulong)in_stack_ffffffffffffff48 >> 0x20);
        if (iVar4 != 0) {
          if (iVar4 == 8) goto LAB_ffffffff80d521e8;
          goto LAB_ffffffff80d522e2;
        }
LAB_ffffffff80d51c1b:
        puVar1 = (ulong *)(puVar23[0x28] + uVar10 * 8);
        *puVar1 = *puVar1 & ~uVar13;
LAB_ffffffff80d51c2d:
        *(int *)((long)puVar23 + 0x1b4) = *(int *)((long)puVar23 + 0x1b4) + -1;
        break;
      default:
        goto switchD_ffffffff80d51a38_caseD_3;
      case 5:
        if ((*(byte *)((long)puVar23 + 0x11c) & 1) == 0) {
          uVar16 = puVar23[1];
          pcVar20 = "Unexpected R_X86_64_COPY relocation in dynamic library %s\n";
          uVar6 = 0x1e71;
          goto LAB_ffffffff80d52376;
        }
        break;
      case 0x10:
      case 0x11:
        local_48 = (undefined8 *)0x0;
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar4 = copyout(&local_48,uVar16,8);
        uVar28 = (undefined4)((ulong)in_stack_ffffffffffffff48 >> 0x20);
        if (iVar4 == 0) {
LAB_ffffffff80d51bb6:
          puVar1 = (ulong *)(puVar23[0x28] + uVar10 * 8);
          *puVar1 = *puVar1 & ~uVar13;
          goto LAB_ffffffff80d51c2d;
        }
        pcVar20 = "copyout() failed. where=0x%lx #3\n";
        uVar6 = 0x1e82;
        goto LAB_ffffffff80d52376;
      case 0x15:
        local_48 = (undefined8 *)((ulong)local_48 & 0xffffffff00000000);
        copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
        iVar4 = copyout(&local_48,uVar16,4);
        uVar28 = (undefined4)((ulong)in_stack_ffffffffffffff48 >> 0x20);
        if (iVar4 == 0) goto LAB_ffffffff80d51bb6;
        pcVar20 = "copyout() failed. where=0x%lx #4\n";
        uVar6 = 0x1e91;
LAB_ffffffff80d52376:
        FUN_ffffffff80d4aa10("dynlib_unlink_non_plt_reloc_each",uVar6,"ERROR",pcVar20,uVar16);
LAB_ffffffff80d5237d:
        uVar24 = 0xffffffff;
LAB_ffffffff80d52387:
        FUN_ffffffff80d4aa10
                  ("dynlib_unlink_imported_symbols_each",0x1dd2,"ERROR",
                   "dynlib_unlink_non_plt_reloc_each() fails\n");
        goto LAB_ffffffff80d523a8;
      }
switchD_ffffffff80d51a38_caseD_0:
      uVar27 = (int)uVar17 + 1;
      uVar17 = (ulong)uVar27;
      lVar15 = puVar23[0x29];
    } while (((ulong)((long)(int)uVar27 * 0x18) < *(ulong *)(lVar15 + 0x60)) &&
            (plVar25 = (long *)((long)(int)uVar27 * 0x18 + *(long *)(lVar15 + 0x58)),
            plVar25 != (long *)0x0));
  }
  puVar7 = param_2 + 0x1a;
  do {
    puVar7 = (undefined8 *)*puVar7;
    if (puVar7 == (undefined8 *)0x0) goto LAB_ffffffff80d51cc2;
  } while (*(short *)((long)puVar7 + 0xe) != 0);
  if ((ulong)*(uint *)(puVar7 + 1) < *(ulong *)(param_2[0x29] + 0x40)) {
    local_80 = (ulong)*(uint *)(puVar7 + 1) + *(long *)(param_2[0x29] + 0x38);
  }
  else {
    FUN_ffffffff80d4aa10
              ("obj_get_str",0x279c,"ERROR","offset=%lx is out of range of string table of %s.\n");
    lVar15 = puVar23[0x29];
LAB_ffffffff80d51cc2:
    local_80 = 0;
  }
  if ((*(long *)(lVar15 + 0x50) != 0) &&
     (plVar25 = *(long **)(lVar15 + 0x48), plVar25 != (long *)0x0)) {
    iVar4 = 1;
    iVar19 = 0;
LAB_ffffffff80d51cea:
    uVar28 = (undefined4)((ulong)in_stack_ffffffffffffff48 >> 0x20);
    uVar26 = *(ulong *)(lVar15 + 0x60) / 0x18 + (long)(iVar4 + -1);
    if ((*(ulong *)(puVar23[0x28] + (uVar26 >> 6) * 8) >> (uVar26 & 0x3f) & 1) != 0) {
      uVar11 = plVar25[1] & 0xffffffff;
      if (uVar11 == 7) {
        uVar11 = (ulong)plVar25[1] >> 0x20;
        if ((*(byte *)(param_1 + 0x28) & 0x40) == 0) {
          lVar14 = ref_find_symdef(param_1,uVar11,puVar23,&local_48,1,0);
          if (lVar14 == 0) {
            lVar14 = puVar23[0x29];
            if ((((ulong)plVar25[1] >> 0x20) * 0x18 < *(ulong *)(lVar14 + 0x30)) &&
               (puVar18 = (uint *)(((ulong)plVar25[1] >> 0x20) * 0x18 + *(long *)(lVar14 + 0x28)),
               puVar18 != (uint *)0x0)) {
              uVar26 = (ulong)*puVar18;
              if (uVar26 < *(ulong *)(lVar14 + 0x40)) {
                pcVar20 = (char *)(uVar26 + *(long *)(lVar14 + 0x38));
              }
              else {
                FUN_ffffffff80d4aa10
                          ("obj_get_str",0x279c,"ERROR",
                           "offset=%lx is out of range of string table of %s.\n",uVar26,puVar23[1]);
                pcVar20 = (char *)0x0;
              }
            }
            else {
              puVar18 = (uint *)0x0;
              pcVar20 = "*unknown*";
            }
            FUN_ffffffff80d4aa10
                      ("dynlib_unlink_plt_reloc_each",0x1eea,"ERROR",
                       "failed to lookup symbol symp=%p name=%s\n",puVar18,pcVar20);
          }
          else if (local_48 == param_2) goto LAB_ffffffff80d51e40;
        }
        else {
          lVar14 = *(long *)(lVar15 + 0x28);
          uVar17 = (ulong)*(uint *)(lVar14 + uVar11 * 0x18);
          if (uVar17 < *(ulong *)(lVar15 + 0x40)) {
            lVar8 = uVar17 + *(long *)(lVar15 + 0x38);
          }
          else {
            FUN_ffffffff80d4aa10
                      ("obj_get_str",0x279c,"ERROR",
                       "offset=%lx is out of range of string table of %s.\n",uVar17,puVar23[1]);
            lVar8 = 0;
          }
          lVar8 = FUN_ffffffff80d59460(puVar23,lVar8);
          bVar2 = *(byte *)(lVar14 + uVar11 * 0x18 + 4);
          if ((((0xf < bVar2) && ((bVar2 & 0xf) != 3)) && (lVar8 != 0)) &&
             (iVar5 = strcmp(local_80,lVar8), iVar5 == 0)) {
LAB_ffffffff80d51e40:
            if (*(int *)(*(long *)puVar23[10] + 8) == 2) {
              local_40 = (undefined8 *)((long)iVar19 + puVar23[6] + puVar23[0x15]);
            }
            else {
              local_40 = (undefined8 *)((long)(iVar4 + -1) | 0xeffffffe00000000);
            }
            lVar14 = puVar23[6] + *plVar25;
            copyin_e46cc0(*in_GS_OFFSET,"copyout",0);
            iVar5 = copyout(&local_40,lVar14,8);
            uVar28 = (undefined4)((ulong)in_stack_ffffffffffffff48 >> 0x20);
            if (iVar5 != 0) {
              FUN_ffffffff80d4aa10
                        ("dynlib_unlink_plt_reloc_each",0x1f03,"ERROR",
                         "copyout() failed. where=%p\n",lVar14);
              goto LAB_ffffffff80d52064;
            }
            puVar1 = (ulong *)(puVar23[0x28] + (uVar26 >> 6) * 8);
            *puVar1 = *puVar1 & ~(1L << (uVar26 & 0x3f));
            *(int *)(puVar23 + 0x36) = *(int *)(puVar23 + 0x36) + -1;
          }
        }
        goto LAB_ffffffff80d51f4f;
      }
      FUN_ffffffff80d4aa10
                ("dynlib_unlink_plt_reloc_each",0x1ed4,"ERROR",
                 "R_TYPE (%ld) is bad. (Expected %d: R_X86_64_JMP_SLOT)",uVar11,7);
LAB_ffffffff80d52064:
      FUN_ffffffff80d4aa10
                ("dynlib_unlink_imported_symbols_each",0x1dd8,"ERROR",
                 "dynlib_unlink_plt_reloc_each() fails\n");
      uVar24 = 0xffffffff;
LAB_ffffffff80d523a8:
      FUN_ffffffff80d4aa10
                ("dynlib_unlink_imported_symbols",0x1db0,"ERROR",
                 "Failed dynlib_unlink_imported_symbols_each(..., %s, %s)=%08x\n",lVar22,lVar21,
                 CONCAT44(uVar28,uVar24));
      goto LAB_ffffffff80d523d3;
    }
LAB_ffffffff80d51f4f:
    lVar14 = (long)iVar4;
    lVar15 = puVar23[0x29];
    if ((ulong)(lVar14 * 0x18) < *(ulong *)(lVar15 + 0x50)) goto code_r0xffffffff80d51f6f;
  }
LAB_ffffffff80d517f4:
  puVar23 = (undefined8 *)*puVar23;
  goto LAB_ffffffff80d517f8;
code_r0xffffffff80d51f6f:
  iVar4 = iVar4 + 1;
  iVar19 = iVar19 + 0x10;
  plVar25 = (long *)(lVar14 * 0x18 + *(long *)(lVar15 + 0x48));
  if (plVar25 == (long *)0x0) goto LAB_ffffffff80d517f4;
  goto LAB_ffffffff80d51cea;
}

