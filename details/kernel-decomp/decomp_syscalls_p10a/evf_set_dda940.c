// evf_set_dda940 @ ffffffff80dda940  (PS5 kernel 14.22, Ghidra decompilation)


void evf_set_dda940(ulong *param_1,ulong param_2)

{
  ulong *puVar1;
  code *pcVar2;
  ulong uVar3;
  ulong *puVar4;
  ulong uVar5;
  ulong *puVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  ulong *puVar9;
  
  mtx_lock_flags(param_1 + 4,0,0,0);
  if ((*(byte *)((long)param_1 + 0x49) & 0x10) == 0) {
    param_2 = param_2 | *param_1;
    *param_1 = param_2;
    puVar9 = (ulong *)param_1[7];
    do {
      if (puVar9 == (ulong *)0x0) break;
      puVar1 = (ulong *)*puVar9;
      uVar5 = puVar9[3];
      uVar3 = puVar9[5];
      puVar6 = puVar1;
      if ((uVar3 & 1) == 0) {
        if ((uVar5 & param_2) != 0) {
          puVar9[4] = param_2;
          if ((uVar3 & 0x10) == 0) {
            if ((uVar3 & 0x20) != 0) {
              uVar5 = ~uVar5 & *param_1;
              goto LAB_ffffffff80ddaa11;
            }
          }
          else {
            uVar5 = 0;
LAB_ffffffff80ddaa11:
            *param_1 = uVar5;
            puVar6 = (ulong *)*puVar9;
          }
          if (puVar6 == (ulong *)0x0) {
            puVar6 = (ulong *)puVar9[1];
            if ((ulong *)*puVar6 == puVar9) goto LAB_ffffffff80ddaa6f;
          }
          else {
            if ((ulong *)puVar6[1] != puVar9) {
              maybe___rw_wunlock_hard();
              maybe_softdep_flushworklist
                        (0xffffffff80ddaafb,puVar9,*puVar9,*(undefined8 *)(*puVar9 + 8),puVar9);
              uVar5 = *puVar9;
              uVar8 = 0x17;
LAB_ffffffff80ddab57:
              maybe_panic(uVar8,
                          "Bad link in \"list\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                          ,puVar9,uVar5,*(undefined8 *)(uVar5 + 8),puVar9);
                    /* WARNING: Does not return */
              pcVar2 = (code *)invalidInstructionException();
              (*pcVar2)();
            }
            puVar4 = (ulong *)puVar9[1];
            if ((ulong *)*puVar4 == puVar9) goto LAB_ffffffff80dda980;
          }
          maybe___rw_wunlock_hard();
          FUN_ffffffff80a017c0
                    (0xffffffff80ddaa94,puVar9,(undefined8 *)puVar9[1],*(undefined8 *)puVar9[1]);
          puVar7 = (undefined8 *)puVar9[1];
          uVar8 = 0x1b;
LAB_ffffffff80ddaaec:
          maybe_panic(uVar8,"Bad link in \"list\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                      puVar9,puVar7,*puVar7);
                    /* WARNING: Does not return */
          pcVar2 = (code *)invalidInstructionException();
          (*pcVar2)();
        }
      }
      else {
        if ((~param_2 & uVar5) != 0) goto LAB_ffffffff80dda9a5;
        puVar9[4] = param_2;
        if ((uVar3 & 0x10) == 0) {
          if ((uVar3 & 0x20) != 0) {
            uVar5 = ~uVar5 & *param_1;
            goto LAB_ffffffff80ddaa37;
          }
        }
        else {
          uVar5 = 0;
LAB_ffffffff80ddaa37:
          *param_1 = uVar5;
          puVar6 = (ulong *)*puVar9;
        }
        if (puVar6 == (ulong *)0x0) {
          puVar6 = (ulong *)puVar9[1];
          if ((ulong *)*puVar6 != puVar9) {
LAB_ffffffff80ddaac1:
            maybe___rw_wunlock_hard();
            FUN_ffffffff80a017c0
                      (0xffffffff80ddaac1,puVar9,(undefined8 *)puVar9[1],*(undefined8 *)puVar9[1]);
            puVar7 = (undefined8 *)puVar9[1];
            uVar8 = 0x13;
            goto LAB_ffffffff80ddaaec;
          }
LAB_ffffffff80ddaa6f:
          param_1[8] = (ulong)puVar6;
        }
        else {
          if ((ulong *)puVar6[1] != puVar9) {
            maybe___rw_wunlock_hard();
            maybe_softdep_flushworklist
                      (0xffffffff80ddab2a,puVar9,*puVar9,*(undefined8 *)(*puVar9 + 8),puVar9);
            uVar5 = *puVar9;
            uVar8 = 0xf;
            goto LAB_ffffffff80ddab57;
          }
          puVar4 = (ulong *)puVar9[1];
          if ((ulong *)*puVar4 != puVar9) goto LAB_ffffffff80ddaac1;
LAB_ffffffff80dda980:
          puVar6[1] = (ulong)puVar4;
        }
        *(ulong *)puVar9[1] = *puVar9;
        *(undefined4 *)((long)puVar9 + 0x2c) = 1;
        FUN_ffffffff8094cd00(param_1 + 5,puVar9[2]);
        param_2 = *param_1;
      }
LAB_ffffffff80dda9a5:
      puVar9 = puVar1;
    } while (param_2 != 0);
  }
  mtx_unlock_flags(param_1 + 4,0,0,0);
  return;
}

