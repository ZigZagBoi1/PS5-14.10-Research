// uma_zfree @ ffffffff80644f20  (PS5 kernel 14.22, Ghidra decompilation)


void uma_zfree(long param_1,long param_2,ulong param_3)

{
  long *plVar1;
  ushort *puVar2;
  char cVar3;
  ushort uVar4;
  ushort uVar5;
  uint uVar6;
  code *pcVar7;
  byte bVar8;
  ushort uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  int iVar14;
  long lVar15;
  ushort *puVar16;
  ulong uVar17;
  undefined4 *puVar18;
  uint uVar19;
  ulong uVar20;
  undefined8 uVar21;
  long lVar22;
  long lVar23;
  undefined8 *puVar24;
  long *plVar25;
  undefined8 uVar26;
  undefined8 *puVar27;
  long in_GS_OFFSET;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  if (param_2 != 0) {
    pcVar7 = *(code **)(param_1 + 0x98);
    if (pcVar7 != (code *)0x0) {
      if (0xc < ((ulong)((long)&LAB_ffffffff804765d0 + -(long)pcVar7) >> 3 | -(long)pcVar7 << 0x3d))
      {
        FUN_ffffffff80658740(&DAT_ffffffff81d01e20,pcVar7);
      }
      (*pcVar7)(param_2,*(undefined4 *)(param_1 + 0xcc),param_3);
    }
    if ((*(byte *)(param_1 + 0xcb) & 0x40) == 0) {
      FUN_ffffffff808aeab0();
      lVar22 = (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40;
      iVar13 = FUN_ffffffff80645cb0
                         (*(undefined8 *)(param_1 + 0x180 + lVar22),
                          *(undefined8 *)(param_1 + 0x188 + lVar22),param_2,param_3);
      bVar8 = (byte)((ulong)param_2 >> 0x38);
      uVar9 = (ushort)((ulong)param_2 >> 0x30);
      uVar10 = (uint)((ulong)param_2 >> 0x18);
      uVar19 = (uint)((ulong)param_2 >> 0x20);
      uVar12 = (uint)((ulong)param_2 >> 8);
      uVar11 = (uint)((ulong)param_2 >> 0x10);
      if (iVar13 == 0) {
        puVar24 = (undefined8 *)(param_1 + 0x180 + lVar22);
      }
      else {
        lVar22 = param_1 + 0x180;
        plVar1 = (long *)(param_1 + 0x60);
LAB_ffffffff80645000:
        do {
          FUN_ffffffff808aead0();
          if ((((*(byte *)(param_1 + 0xca) & 1) != 0) || (*(short *)(param_1 + 0x120) == 0)) ||
             (DAT_ffffffff81d01e10 != 0)) goto LAB_ffffffff806459c1;
          iVar13 = FUN_ffffffff806d0570(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
          if (iVar13 == 0) {
            mtx_lock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
          }
          FUN_ffffffff808aeab0();
          lVar15 = (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40;
          lVar23 = *(long *)(lVar22 + lVar15);
          plVar25 = *(long **)(param_1 + 0x188 + lVar15);
          LOCK();
          *(long *)(param_1 + 0x100) =
               *(long *)(param_1 + 0x100) + *(long *)(param_1 + 400 + lVar15);
          UNLOCK();
          puVar24 = (undefined8 *)(lVar22 + lVar15);
          LOCK();
          *(long *)(param_1 + 0x110) =
               *(long *)(param_1 + 0x110) + *(long *)(param_1 + 0x198 + lVar15);
          UNLOCK();
          *(undefined8 *)(param_1 + 400 + lVar15) = 0;
          *(undefined8 *)(param_1 + 0x198 + lVar15) = 0;
          iVar14 = FUN_ffffffff80645cb0(lVar23,plVar25,param_2,param_3);
          if (iVar14 == 0) {
            mtx_unlock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
            if (*(char *)(param_1 + 0x126) == '\0') goto LAB_ffffffff80645aec;
            uVar19 = (uVar10 & 0xff ^ uVar11 & 0xffff ^ uVar12 & 0xffffff ^
                      uVar19 ^ uVar19 >> 8 ^ (uint)uVar9 ^ (uint)bVar8 ^ (uint)param_2) & 0xff;
            if (((*(byte *)(param_1 + 0x124) ^ uVar19) ==
                 (uint)*(byte *)(param_2 + (ulong)*(uint *)(param_1 + 0xcc))) &&
               ((uVar19 ^ *(byte *)(param_1 + 0x125)) ==
                (uint)*(byte *)(param_2 + 1 + (ulong)*(uint *)(param_1 + 0xcc))))
            goto LAB_ffffffff80645aec;
            printf("Corrupted canary\n");
            FUN_ffffffff80645e50(param_1,param_2);
            FUN_ffffffff80a01050();
            FUN_ffffffff80a00fa0(0xffffffff80645bc7,*(undefined8 *)(param_1 + 0x48));
            uVar21 = *(undefined8 *)(param_1 + 0x48);
            uVar26 = 0x6c;
            goto LAB_ffffffff80645c9d;
          }
          if (plVar25 != (long *)0x0 && lVar23 != 0) {
            puVar24[1] = 0;
            lVar23 = *plVar1;
            *plVar25 = lVar23;
            if (lVar23 != 0) {
              *(long **)(lVar23 + 8) = plVar25;
            }
            *plVar1 = (long)plVar25;
            plVar25[1] = (long)plVar1;
          }
          FUN_ffffffff808aead0();
          if ((iVar13 == 0) && (*(ushort *)(param_1 + 0x120) < 0xfd)) {
            *(ushort *)(param_1 + 0x120) = *(ushort *)(param_1 + 0x120) + 1;
          }
          mtx_unlock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
          uVar6 = *(uint *)(param_1 + 200);
          if (((uVar6 & 0x10000) != 0 || DAT_ffffffff81d01e10 != 0) ||
             ((uVar20 = (ulong)uVar6, (uVar6 & 0x10000000) != 0 &&
              (uVar20 = param_3 | 0x10000000, (param_3 & 0x10000000) != 0))))
          goto LAB_ffffffff806459c1;
          puVar24 = &DAT_ffffffff81d01f50;
          do {
            puVar27 = puVar24;
            puVar24 = puVar27 + 3;
            if (*(uint *)((long)puVar27 + 0x14) == 0) break;
          } while (*(uint *)(param_1 + 0xcc) <= *(uint *)((long)puVar27 + 0x14));
          lVar23 = 0;
          iVar13 = ((uint)(uVar20 >> 0x1f) & 1) * 0x200 + 1;
          if (*(short *)(puVar27 + 2) == 0) {
            lVar23 = -0x18;
          }
          uVar4 = *(ushort *)(lVar23 + -8 + (long)puVar24);
          uVar5 = *(ushort *)(lVar23 + -6 + (long)puVar24);
          puVar16 = (ushort *)
                    uma_zalloc(*(undefined8 *)(lVar23 + -0x18 + (long)puVar24),uVar20,iVar13);
          if (puVar16 == (ushort *)0x0) goto LAB_ffffffff806459c1;
          *puVar16 = uVar4;
          puVar16[2] = uVar5;
          puVar16[1] = 0;
          if (uVar4 != 0) {
            uVar17 = 0;
            do {
              puVar2 = puVar16 + uVar17 * 4 + 8;
              puVar2[0] = 0;
              puVar2[1] = 0;
              puVar2[2] = 0;
              puVar2[3] = 0;
              uVar17 = uVar17 + 1;
            } while (uVar4 != uVar17);
          }
          puVar16[4] = 0;
          puVar16[5] = 0;
          puVar16[6] = 0;
          puVar16[7] = 0;
          if ((*(byte *)(param_1 + 0xca) & 8) != 0) {
            lVar23 = uma_zalloc(*(undefined8 *)((long)puVar27 + lVar23),uVar20,iVar13);
            *(long *)(puVar16 + 4) = lVar23;
            if ((lVar23 != 0) && (uVar4 != 0)) {
              uVar17 = 0;
              do {
                *(undefined8 *)(*(long *)(puVar16 + 4) + 8 + uVar17 * 8) = 0;
                uVar17 = uVar17 + 1;
              } while (uVar4 != uVar17);
            }
          }
          mtx_lock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
          cVar3 = *(char *)(param_1 + 0x12a);
          mtx_unlock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
          if ((cVar3 == '\0') &&
             (puVar18 = (undefined4 *)uma_zalloc(DAT_ffffffff8373af00,uVar20,iVar13),
             puVar18 != (undefined4 *)0x0)) {
            *puVar18 = 0x30;
            *(ushort *)(puVar18 + 1) = uVar5;
            *(undefined8 *)(puVar18 + 4) = 0;
            *(undefined8 *)(puVar18 + 6) = 0;
            *(undefined8 *)(puVar18 + 8) = 0;
            *(undefined8 *)(puVar18 + 10) = 0;
            *(undefined8 *)(puVar18 + 0xc) = 0;
            *(undefined8 *)(puVar18 + 0xe) = 0;
            *(undefined8 *)(puVar18 + 0x10) = 0;
            *(undefined8 *)(puVar18 + 0x12) = 0;
            *(undefined8 *)(puVar18 + 0x14) = 0;
            *(undefined8 *)(puVar18 + 0x16) = 0;
            *(undefined8 *)(puVar18 + 0x18) = 0;
            *(undefined8 *)(puVar18 + 0x1a) = 0;
            *(undefined8 *)(puVar18 + 0x1c) = 0;
            *(undefined8 *)(puVar18 + 0x1e) = 0;
            *(undefined8 *)(puVar18 + 0x20) = 0;
            *(undefined8 *)(puVar18 + 0x22) = 0;
            *(undefined8 *)(puVar18 + 0x24) = 0;
            *(undefined8 *)(puVar18 + 0x26) = 0;
            *(undefined8 *)(puVar18 + 0x28) = 0;
            *(undefined8 *)(puVar18 + 0x2a) = 0;
            *(undefined8 *)(puVar18 + 0x2c) = 0;
            *(undefined8 *)(puVar18 + 0x2e) = 0;
            *(undefined8 *)(puVar18 + 0x30) = 0;
            *(undefined8 *)(puVar18 + 0x32) = 0;
            *(undefined8 *)(puVar18 + 0x34) = 0;
            *(undefined8 *)(puVar18 + 0x36) = 0;
            *(undefined8 *)(puVar18 + 0x38) = 0;
            *(undefined8 *)(puVar18 + 0x3a) = 0;
            *(undefined8 *)(puVar18 + 0x3c) = 0;
            *(undefined8 *)(puVar18 + 0x3e) = 0;
            *(undefined8 *)(puVar18 + 0x40) = 0;
            *(undefined8 *)(puVar18 + 0x42) = 0;
            *(undefined8 *)(puVar18 + 0x44) = 0;
            *(undefined8 *)(puVar18 + 0x46) = 0;
            *(undefined8 *)(puVar18 + 0x48) = 0;
            *(undefined8 *)(puVar18 + 0x4a) = 0;
            *(undefined8 *)(puVar18 + 0x4c) = 0;
            *(undefined8 *)(puVar18 + 0x4e) = 0;
            *(undefined8 *)(puVar18 + 0x50) = 0;
            *(undefined8 *)(puVar18 + 0x52) = 0;
            *(undefined8 *)(puVar18 + 0x54) = 0;
            *(undefined8 *)(puVar18 + 0x56) = 0;
            *(undefined8 *)(puVar18 + 0x58) = 0;
            *(undefined8 *)(puVar18 + 0x5a) = 0;
            *(undefined8 *)(puVar18 + 0x5c) = 0;
            *(undefined8 *)(puVar18 + 0x5e) = 0;
            *(undefined8 *)(puVar18 + 0x60) = 0;
            *(undefined8 *)(puVar18 + 0x62) = 0;
            *(undefined8 *)(puVar18 + 2) = 0;
            if ((*(byte *)(param_1 + 0xca) & 8) == 0) {
              lVar23 = 0;
            }
            else {
              lVar23 = uma_zalloc(DAT_ffffffff8373af00,uVar20,iVar13);
              *(undefined8 *)(lVar23 + 8) = 0;
              *(undefined8 *)(lVar23 + 0x10) = 0;
              *(undefined8 *)(lVar23 + 0x18) = 0;
              *(undefined8 *)(lVar23 + 0x20) = 0;
              *(undefined8 *)(lVar23 + 0x28) = 0;
              *(undefined8 *)(lVar23 + 0x30) = 0;
              *(undefined8 *)(lVar23 + 0x38) = 0;
              *(undefined8 *)(lVar23 + 0x40) = 0;
              *(undefined8 *)(lVar23 + 0x48) = 0;
              *(undefined8 *)(lVar23 + 0x50) = 0;
              *(undefined8 *)(lVar23 + 0x58) = 0;
              *(undefined8 *)(lVar23 + 0x60) = 0;
              *(undefined8 *)(lVar23 + 0x68) = 0;
              *(undefined8 *)(lVar23 + 0x70) = 0;
              *(undefined8 *)(lVar23 + 0x78) = 0;
              *(undefined8 *)(lVar23 + 0x80) = 0;
              *(undefined8 *)(lVar23 + 0x88) = 0;
              *(undefined8 *)(lVar23 + 0x90) = 0;
              *(undefined8 *)(lVar23 + 0x98) = 0;
              *(undefined8 *)(lVar23 + 0xa0) = 0;
              *(undefined8 *)(lVar23 + 0xa8) = 0;
              *(undefined8 *)(lVar23 + 0xb0) = 0;
              *(undefined8 *)(lVar23 + 0xb8) = 0;
              *(undefined8 *)(lVar23 + 0xc0) = 0;
              *(undefined8 *)(lVar23 + 200) = 0;
              *(undefined8 *)(lVar23 + 0xd0) = 0;
              *(undefined8 *)(lVar23 + 0xd8) = 0;
              *(undefined8 *)(lVar23 + 0xe0) = 0;
              *(undefined8 *)(lVar23 + 0xe8) = 0;
              *(undefined8 *)(lVar23 + 0xf0) = 0;
              *(undefined8 *)(lVar23 + 0xf8) = 0;
              *(undefined8 *)(lVar23 + 0x100) = 0;
              *(undefined8 *)(lVar23 + 0x108) = 0;
              *(undefined8 *)(lVar23 + 0x110) = 0;
              *(undefined8 *)(lVar23 + 0x118) = 0;
              *(undefined8 *)(lVar23 + 0x120) = 0;
              *(undefined8 *)(lVar23 + 0x128) = 0;
              *(undefined8 *)(lVar23 + 0x130) = 0;
              *(undefined8 *)(lVar23 + 0x138) = 0;
              *(undefined8 *)(lVar23 + 0x140) = 0;
              *(undefined8 *)(lVar23 + 0x148) = 0;
              *(undefined8 *)(lVar23 + 0x150) = 0;
              *(undefined8 *)(lVar23 + 0x158) = 0;
              *(undefined8 *)(lVar23 + 0x160) = 0;
              *(undefined8 *)(lVar23 + 0x168) = 0;
              *(undefined8 *)(lVar23 + 0x170) = 0;
              *(undefined8 *)(lVar23 + 0x178) = 0;
              *(undefined8 *)(lVar23 + 0x180) = 0;
            }
            mtx_lock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
            if (*(char *)(param_1 + 0x12a) == '\0') {
              *(undefined1 *)(param_1 + 0x12a) = 1;
              *(undefined4 **)(param_1 + 0x130) = puVar18;
              *(long *)(puVar18 + 2) = lVar23;
              mtx_unlock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
            }
            else {
              mtx_unlock_flags(*(long *)(param_1 + 0x40) + 0x18,0,0,0);
              uma_zfree(DAT_ffffffff8373af00,puVar18,uVar20);
              if (lVar23 != 0) {
                uma_zfree(DAT_ffffffff8373af00,lVar23,uVar20);
              }
            }
          }
          FUN_ffffffff808aeab0();
          lVar23 = (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40;
          if (*(long *)(lVar22 + lVar23) == 0) {
            puVar24 = (undefined8 *)(lVar23 + lVar22);
            *puVar24 = puVar16;
            lVar23 = puVar24[1];
          }
          else {
            FUN_ffffffff808aead0();
            puVar24 = &DAT_ffffffff81d01f38;
            do {
              puVar2 = (ushort *)(puVar24 + 5);
              puVar24 = puVar24 + 3;
              if (*puVar2 == 0) break;
            } while (*puVar16 != *puVar2);
            uVar20 = (ulong)*(uint *)(param_1 + 200);
            if ((*(uint *)(param_1 + 200) & 0x10000000) != 0) {
              uVar20 = param_3;
            }
            if (*(long *)(puVar16 + 4) != 0) {
              uma_zfree(*puVar24,*(long *)(puVar16 + 4),uVar20);
              puVar16[4] = 0;
              puVar16[5] = 0;
              puVar16[6] = 0;
              puVar16[7] = 0;
            }
            uma_zfree(*puVar24,puVar16,uVar20);
            uVar6 = *(uint *)(param_1 + 200);
            if (((uVar6 & 0x10000) != 0 || DAT_ffffffff81d01e10 != 0) ||
               ((uVar20 = (ulong)uVar6, (uVar6 & 0x10000000) != 0 &&
                (uVar20 = param_3 | 0x10000000, (param_3 & 0x10000000) != 0))))
            goto LAB_ffffffff806459c1;
            plVar25 = &DAT_ffffffff81d01bb0;
            if (DAT_ffffffff81d01bc0 != 0) {
              plVar25 = &DAT_ffffffff81d01bb0;
              iVar13 = DAT_ffffffff81d01bc0;
              do {
                if ((int)(uint)*(ushort *)(param_1 + 0x120) <= iVar13) goto LAB_ffffffff80645873;
                iVar13 = (int)plVar25[5];
                plVar25 = plVar25 + 3;
              } while (iVar13 != 0);
            }
            plVar25 = plVar25 + -3;
LAB_ffffffff80645873:
            lVar23 = *plVar25;
            if (lVar23 == param_1) {
              if ((int)plVar25[5] != 0) {
                plVar25 = plVar25 + 3;
              }
              lVar23 = *plVar25;
            }
            lVar23 = uma_zalloc(lVar23,uVar20,((uint)(uVar20 >> 0x1f) & 1) * 0x200 + 1);
            if (lVar23 == 0) goto LAB_ffffffff806459c1;
            *(undefined2 *)(lVar23 + 0x10) = 0;
            *(short *)(lVar23 + 0x12) = (short)plVar25[2];
            FUN_ffffffff808aeab0();
            lVar15 = (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40;
            if (*(long *)(param_1 + 0x188 + lVar15) != 0) {
              FUN_ffffffff808aead0();
              puVar24 = &DAT_ffffffff81d01bb0;
              uVar20 = (ulong)*(uint *)(param_1 + 200);
              if ((*(uint *)(param_1 + 200) & 0x10000000) != 0) {
                uVar20 = param_3;
              }
              if (DAT_ffffffff81d01bc0 != 0) {
                puVar24 = &DAT_ffffffff81d01bb0;
                iVar13 = DAT_ffffffff81d01bc0;
                do {
                  if (*(short *)(lVar23 + 0x12) <= iVar13) goto LAB_ffffffff80645933;
                  iVar13 = *(int *)(puVar24 + 5);
                  puVar24 = puVar24 + 3;
                } while (iVar13 != 0);
              }
              puVar24 = puVar24 + -3;
LAB_ffffffff80645933:
              uma_zfree(*puVar24,lVar23,uVar20);
              FUN_ffffffff808aeab0();
              lVar23 = (long)*(int *)(in_GS_OFFSET + 0x34) * 0x40;
              iVar13 = FUN_ffffffff80645cb0
                                 (*(undefined8 *)(lVar22 + lVar23),
                                  *(undefined8 *)(param_1 + 0x188 + lVar23),param_2);
              if (iVar13 == 0) {
                puVar24 = (undefined8 *)(lVar22 + lVar23);
                cVar3 = *(char *)(param_1 + 0x126);
                goto joined_r0xffffffff80645c07;
              }
              goto LAB_ffffffff80645000;
            }
            puVar24 = (undefined8 *)(lVar15 + lVar22);
            puVar24[1] = lVar23;
            puVar16 = (ushort *)*puVar24;
          }
          iVar13 = FUN_ffffffff80645cb0(puVar16,lVar23,param_2);
        } while (iVar13 != 0);
      }
      cVar3 = *(char *)(param_1 + 0x126);
joined_r0xffffffff80645c07:
      if (cVar3 != '\0') {
        uVar19 = (uVar10 & 0xff ^ uVar11 & 0xffff ^ uVar12 & 0xffffff ^
                  uVar19 ^ uVar19 >> 8 ^ (uint)uVar9 ^ (uint)bVar8 ^ (uint)param_2) & 0xff;
        if (((*(byte *)(param_1 + 0x124) ^ uVar19) !=
             (uint)*(byte *)(param_2 + (ulong)*(uint *)(param_1 + 0xcc))) ||
           ((uVar19 ^ *(byte *)(param_1 + 0x125)) !=
            (uint)*(byte *)(param_2 + 1 + (ulong)*(uint *)(param_1 + 0xcc)))) {
          printf("Corrupted canary\n");
          FUN_ffffffff80645e50(param_1,param_2);
          FUN_ffffffff80a01050();
          FUN_ffffffff80a00fa0(0xffffffff80645c74,*(undefined8 *)(param_1 + 0x48));
          uVar21 = *(undefined8 *)(param_1 + 0x48);
          uVar26 = 0x68;
LAB_ffffffff80645c9d:
          FUN_ffffffff80ec8050(uVar26,"bad canary (%s)",uVar21);
                    /* WARNING: Does not return */
          pcVar7 = (code *)invalidInstructionException();
          (*pcVar7)();
        }
      }
LAB_ffffffff80645aec:
      puVar24[3] = puVar24[3] + 1;
      if (__stack_chk_guard == local_38) {
        FUN_ffffffff808aead0();
        return;
      }
      goto LAB_ffffffff80645c12;
    }
LAB_ffffffff806459c1:
    pcVar7 = *(code **)(param_1 + 0xa8);
    local_40 = param_2;
    if (pcVar7 != (code *)0x0) {
      if (0x10b < ((ulong)((long)&LAB_ffffffff804747b8 + -(long)pcVar7) >> 3 | -(long)pcVar7 << 0x3d
                  )) {
        FUN_ffffffff80658740(&DAT_ffffffff81d020f0,pcVar7);
      }
      (*pcVar7)(param_2,*(undefined4 *)(param_1 + 0xcc));
    }
    LOCK();
    *(long *)(param_1 + 0x110) = *(long *)(param_1 + 0x110) + 1;
    UNLOCK();
    pcVar7 = *(code **)(param_1 + 0xb8);
    if (0x13 < ((ulong)((long)&LAB_ffffffff80470328 + -(long)pcVar7) >> 3 | -(long)pcVar7 << 0x3d))
    {
      FUN_ffffffff80658740(&DAT_ffffffff81d02110,pcVar7);
    }
    (*pcVar7)(*(undefined8 *)(param_1 + 0xc0),&local_40,1);
  }
  if (__stack_chk_guard == local_38) {
    return;
  }
LAB_ffffffff80645c12:
  FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
  pcVar7 = (code *)invalidInstructionException();
  (*pcVar7)();
}

