// ioctl__zlib @ ffffffff80a9a000  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

int ioctl__zlib(long param_1,long param_2,ulong *param_3,undefined8 param_4,long param_5)

{
  long lVar1;
  long lVar2;
  long lVar3;
  code *pcVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  undefined8 *puVar8;
  ulong uVar9;
  long lVar10;
  long lVar11;
  ulong uVar12;
  ulong uVar13;
  long *in_GS_OFFSET;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar2 = *(long *)(param_1 + 0xa8);
  if (lVar2 == 0) {
    iVar6 = 0x13;
  }
  else {
    lVar10 = lVar2 + 0x20;
    mtx_lock_flags(lVar10,0,0,0);
    do {
      if (*(int *)(lVar2 + 0xa8) != 1) {
        mtx_unlock_flags(lVar10,0,0,0);
        if (param_2 == 0xc0185a03) {
          iVar6 = 0x16;
          if (((ulong)(uint)param_3[1] == 0) || (uVar12 = *param_3, uVar12 == 0))
          goto LAB_ffffffff80a9a5df;
          uVar9 = uVar12 & 0xffffffffffffc000;
          uVar12 = (ulong)(uint)param_3[1] + 0x3fff + uVar12 & 0xffffffffffffc000;
          if ((uVar12 < uVar9) ||
             ((lVar2 = *(long *)(*(long *)(*in_GS_OFFSET + 8) + 0x200),
              uVar9 < *(ulong *)(lVar2 + 0x20) || (*(ulong *)(lVar2 + 0x28) < uVar12)))) {
            iVar6 = 0xd;
            goto LAB_ffffffff80a9a5df;
          }
          maybe__vm_map_lock_read(lVar2,0,0);
          if (uVar12 <= uVar9) goto LAB_ffffffff80a9a5ca;
          iVar6 = maybe__vm_map_clip_start(lVar2,uVar9,&local_40);
          if (((iVar6 == 0) || (*(long *)(local_40 + 0x50) == 0)) ||
             ((*(byte *)(*(long *)(local_40 + 0x50) + 0xa2) & 1) == 0)) goto LAB_ffffffff80a9a362;
          if (uVar12 <= uVar9 + 0x4000) goto LAB_ffffffff80a9a5ca;
          lVar11 = -0x4000;
          lVar10 = (uVar9 - *(long *)(local_40 + 0x20)) + *(long *)(local_40 + 0x58);
          uVar9 = uVar9 + 0x4000;
          goto LAB_ffffffff80a9a56e;
        }
        if (param_2 != 0xc0305a01) {
          iVar6 = -3;
          if (param_2 != 0xc0305a02) goto LAB_ffffffff80a9a5df;
          mtx_lock_flags(lVar10,0,0,0);
          lVar11 = *(long *)(lVar2 + 0x80);
          if (lVar11 == 0) goto LAB_ffffffff80a9a168;
          goto LAB_ffffffff80a9a150;
        }
        iVar6 = 0x16;
        if ((int)param_3[1] != 1) goto LAB_ffffffff80a9a5df;
        puVar8 = (undefined8 *)FUN_ffffffff80a9a9d0(lVar2);
        if (puVar8 == (undefined8 *)0x0) {
          iVar6 = 0x10;
          goto LAB_ffffffff80a9a5df;
        }
        iVar6 = thunk_FUN_ffffffff80811710(*(undefined8 *)(param_5 + 0x140));
        *puVar8 = 0;
        puVar8[1] = puVar8;
        bzero(puVar8 + 7,0x138);
        *(uint *)(puVar8 + 0x2e) = (uint)(iVar6 != 0) * 2;
        *(undefined4 *)(puVar8 + 7) = 0x87030800;
        iVar6 = 0x16;
        uVar12 = param_3[2];
        puVar8[0x34] = uVar12;
        uVar7 = (uint)param_3[4];
        puVar8[0x35] = (ulong)uVar7;
        if ((uVar12 != 0) && (uVar7 != 0)) {
          iVar5 = FUN_ffffffff80a9ab10(uVar12,(ulong)uVar7,&local_40);
          if (iVar5 == 0) {
            puVar8[9] = local_40;
            *(uint *)(puVar8 + 8) = uVar7;
            uVar7 = fubyte(uVar12);
            if ((uVar7 & 0xf0) < 0x41) {
              uVar12 = param_3[3];
              puVar8[0x36] = uVar12;
              uVar7 = *(uint *)((long)param_3 + 0x24);
              puVar8[0x37] = (ulong)uVar7;
              if ((uVar12 == 0) || (uVar7 == 0)) {
                vm_map_unwire(*(undefined8 *)(*(long *)(*in_GS_OFFSET + 8) + 0x200),
                              puVar8[0x34] & 0xffffffffffffc000,
                              puVar8[0x34] + 0x3fff + puVar8[0x35] & 0xffffffffffffc000,0);
              }
              else {
                iVar6 = FUN_ffffffff80a9ab10(uVar12,(ulong)uVar7,&local_40);
                if (iVar6 == 0) {
                  puVar8[10] = local_40;
                  *(uint *)((long)puVar8 + 0x44) = uVar7;
                  puVar8[0x2f] = 0;
                  puVar8[0x30] = (undefined8 *)puVar8[1];
                  *(undefined8 *)puVar8[1] = puVar8 + 7;
                  puVar8[1] = puVar8 + 0x2f;
                  mtx_lock_flags(lVar10,0,0,0);
                  iVar6 = sceSblServiceCryptAsync(puVar8);
                  if (iVar6 == 0) {
                    *(int *)(lVar2 + 0xa4) = *(int *)(lVar2 + 0xa4) + 1;
                    mtx_unlock_flags(lVar10,0,0,0);
                    *param_3 = puVar8[4];
                    iVar6 = 0;
                  }
                  else {
                    mtx_unlock_flags(lVar10,0,0,0);
                    FUN_ffffffff80a9a870(lVar2,puVar8);
                    iVar6 = 5;
                  }
                  goto LAB_ffffffff80a9a5df;
                }
                vm_map_unwire(*(undefined8 *)(*(long *)(*in_GS_OFFSET + 8) + 0x200),
                              puVar8[0x34] & 0xffffffffffffc000,
                              puVar8[0x34] + 0x3fff + puVar8[0x35] & 0xffffffffffffc000,0);
                iVar6 = 0xd;
              }
            }
            else {
              vm_map_unwire(*(undefined8 *)(*(long *)(*in_GS_OFFSET + 8) + 0x200),
                            puVar8[0x34] & 0xffffffffffffc000,
                            puVar8[0x34] + 0x3fff + puVar8[0x35] & 0xffffffffffffc000,0);
              iVar6 = 0x2d;
            }
          }
          else {
            iVar6 = 0xd;
          }
        }
        FUN_ffffffff80a9a960(lVar2,puVar8);
        goto LAB_ffffffff80a9a5df;
      }
      iVar5 = ipmi_sleep_e322f0((int *)(lVar2 + 0xa8),lVar2 + 8,0x1000,"zlib_ioctl",0,0,0x100);
    } while (iVar5 == 0);
    mtx_unlock_flags(lVar10,0,0,0);
    iVar6 = 4;
    if ((iVar5 != -1) && (iVar5 != 4)) {
      iVar6 = iVar5;
    }
  }
  goto LAB_ffffffff80a9a5df;
  while( true ) {
    if ((lVar11 != 0) &&
       ((*(long *)(local_40 + 0x58) - *(long *)(local_40 + 0x20)) + uVar9 != lVar10 + 0x4000))
    goto LAB_ffffffff80a9a362;
    uVar13 = uVar9 + 0x4000;
    lVar11 = lVar11 + -0x4000;
    lVar10 = (uVar9 - *(long *)(local_40 + 0x20)) + *(long *)(local_40 + 0x58);
    uVar9 = uVar13;
    if (uVar12 <= uVar13) break;
LAB_ffffffff80a9a56e:
    iVar6 = maybe__vm_map_clip_start(lVar2,uVar9,&local_40);
    if (((iVar6 == 0) || (*(long *)(local_40 + 0x50) == 0)) ||
       ((*(byte *)(*(long *)(local_40 + 0x50) + 0xa2) & 1) == 0)) goto LAB_ffffffff80a9a362;
  }
LAB_ffffffff80a9a5ca:
  maybe__vm_map_unlock_read(lVar2,0,0);
  iVar6 = 0;
  goto LAB_ffffffff80a9a5df;
LAB_ffffffff80a9a362:
  maybe__vm_map_unlock_read(lVar2,0,0);
  iVar6 = 0xd;
  goto LAB_ffffffff80a9a5df;
  while (lVar11 = *(long *)(lVar11 + 0x1c8), lVar11 != 0) {
LAB_ffffffff80a9a150:
    if (*(ulong *)(lVar11 + 0x20) == *param_3) {
      lVar3 = *(long *)(lVar11 + 0x1c8);
      if (lVar3 == 0) {
        if (**(long **)(lVar11 + 0x1d0) != lVar11) goto LAB_ffffffff80a9a6a7;
        *(long **)(lVar2 + 0x88) = *(long **)(lVar11 + 0x1d0);
      }
      else {
        lVar1 = lVar11 + 0x1c8;
        if (*(long *)(lVar3 + 0x1d0) != lVar1) {
          maybe___rw_wunlock_hard();
          maybe_softdep_flushworklist
                    (0xffffffff80a9a6e9,lVar11,*(long *)(lVar11 + 0x1c8),
                     *(undefined8 *)(*(long *)(lVar11 + 0x1c8) + 0x1d0),lVar1);
          maybe_panic(0x1b,
                      "Bad link in \"next\", elm != next->prev, elm=%p next=%p next->prev=%p &elm->next=%p"
                      ,lVar11,*(long *)(lVar11 + 0x1c8),
                      *(undefined8 *)(*(long *)(lVar11 + 0x1c8) + 0x1d0),lVar1);
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        if (**(long **)(lVar11 + 0x1d0) != lVar11) {
LAB_ffffffff80a9a6a7:
          maybe___rw_wunlock_hard();
          FUN_ffffffff80a017c0
                    (0xffffffff80a9a6a7,lVar11,*(undefined8 **)(lVar11 + 0x1d0),
                     **(undefined8 **)(lVar11 + 0x1d0));
          maybe_panic(0x1f,"Bad link in \"next\", elm != prev->next, elm=%p prev=%p prev->next=%p",
                      lVar11,*(undefined8 **)(lVar11 + 0x1d0),**(undefined8 **)(lVar11 + 0x1d0));
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        *(long **)(lVar3 + 0x1d0) = *(long **)(lVar11 + 0x1d0);
      }
      **(undefined8 **)(lVar11 + 0x1d0) = *(undefined8 *)(lVar11 + 0x1c8);
      mtx_unlock_flags(lVar10,0,0,0);
      iVar6 = 0x16;
      if (*(ulong *)(lVar11 + 0x20) == *param_3) {
        FUN_ffffffff80a9a870(lVar2,lVar11);
        *(undefined4 *)((long)param_3 + 0x24) = *(undefined4 *)(lVar11 + 0x44);
        *(undefined4 *)(param_3 + 5) = *(undefined4 *)(lVar11 + 0x174);
        iVar6 = 0;
      }
      goto LAB_ffffffff80a9a5df;
    }
  }
LAB_ffffffff80a9a168:
  mtx_unlock_flags(lVar10,0,0,0);
  iVar6 = 0x16;
LAB_ffffffff80a9a5df:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return iVar6;
}

