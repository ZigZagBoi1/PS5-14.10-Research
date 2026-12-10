// ip6_ctloutput @ ffffffff80840130  (PS5 kernel 14.22, Ghidra decompilation)


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong ip6_ctloutput(long param_1,int *param_2)

{
  short sVar1;
  int iVar2;
  ushort *puVar3;
  code *pcVar4;
  long lVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  ulong uVar11;
  ulong *puVar12;
  long lVar13;
  char *pcVar14;
  undefined2 *puVar15;
  long lVar16;
  long lVar17;
  ulong uVar18;
  long lVar19;
  ulong uVar20;
  ulong uVar21;
  long *plVar22;
  undefined2 uVar23;
  undefined2 *puVar24;
  undefined8 uVar25;
  long *plVar26;
  undefined8 uVar27;
  undefined8 unaff_RBX;
  ulong *puVar28;
  long *plVar29;
  int iVar30;
  bool bVar31;
  ulong uStack_850;
  undefined1 auStack_848 [8];
  undefined4 uStack_840;
  undefined4 uStack_83c;
  ulong auStack_838 [3];
  undefined4 uStack_81c;
  undefined *puStack_1d0;
  long lStack_1c8;
  undefined8 uStack_1c0;
  ulong uStack_1b8;
  long lStack_1b0;
  undefined4 uStack_1a8;
  undefined8 uStack_1a4;
  undefined8 uStack_19c;
  uint uStack_194;
  undefined1 auStack_190 [16];
  uint auStack_180 [2];
  undefined4 uStack_178;
  undefined8 uStack_170;
  undefined8 uStack_168;
  undefined4 uStack_160;
  char cStack_f8;
  char cStack_f7;
  undefined2 uStack_f6;
  undefined *puStack_f0;
  long lStack_e8;
  char *pcStack_e0;
  ulong uStack_d8;
  uint uStack_d0;
  uint uStack_cc;
  uint uStack_c8;
  char cStack_c0;
  char cStack_bf;
  undefined2 uStack_be;
  char acStack_b8 [64];
  long alStack_78 [4];
  undefined *puStack_58;
  long lStack_50;
  undefined *puStack_40;
  undefined8 uStack_38;
  
  lVar17 = ___stack_chk_guard;
  uStack_38 = ___stack_chk_guard;
  lVar13 = *(long *)(param_1 + 0x18);
  iVar9 = *param_2;
  iVar30 = param_2[2];
  iVar2 = param_2[6];
  lVar16 = *(long *)(param_2 + 8);
  auStack_848._0_4_ = 0;
  if (param_2[1] != 0x29) {
    if ((param_2[1] == 0xffff) && (iVar9 == 1)) {
      if (iVar30 == 0x1014) {
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        *(undefined2 *)(lVar13 + 0xc2) = *(undefined2 *)(param_1 + 0x368);
      }
      else {
        if (iVar30 != 0x200) {
          uVar11 = 0x16;
          if (iVar30 != 4) goto LAB_ffffffff80840f1d;
          func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
          *(uint *)(lVar13 + 0x70) =
               (*(uint *)(lVar13 + 0x70) & 0xffffffdf) + (*(uint *)(param_1 + 8) & 4) * 8;
          func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
          goto LAB_ffffffff80840f1b;
        }
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        *(uint *)(lVar13 + 0x70) =
             (*(uint *)(lVar13 + 0x70) & 0xfffffff7) + (*(uint *)(param_1 + 8) >> 9 & 1) * 8;
      }
      func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
      uVar11 = 0;
      goto LAB_ffffffff80840f1d;
    }
    goto LAB_ffffffff80840d7a;
  }
  if (iVar9 != 0) {
    if (iVar9 != 1) goto LAB_ffffffff80840f1b;
    uVar11 = 0x2a;
    uVar8 = iVar30 - 4;
    if (0x51 < uVar8) goto LAB_ffffffff80840f1d;
    sVar1 = *(short *)(*(long *)(param_1 + 0x28) + 0x10);
    switch(uVar8) {
    case 0:
    case 0x17:
    case 0x20:
    case 0x21:
    case 0x22:
    case 0x27:
    case 0x2b:
    case 0x35:
    case 0x37:
    case 0x3c:
    case 0x3d:
    case 0x42:
      bVar31 = lVar16 != 0;
      if (iVar30 == 0x40 && bVar31) {
        uVar11 = func_0xffffffff80d079b0(lVar16,0x1fa);
        if ((int)uVar11 != 0) break;
        bVar31 = true;
      }
      goto code_r0xffffffff8084055b;
    case 5:
    case 6:
    case 7:
    case 8:
    case 9:
    case 0x46:
    case 0x4c:
    case 0x4d:
    case 0x4e:
    case 0x4f:
    case 0x50:
    case 0x51:
      puVar3 = *(ushort **)(*(long *)(lVar13 + 0x58) + 0x28);
      uVar11 = 0x2d;
      if ((puVar3[8] == 0x102) || ((*puVar3 & 0xfffe) != 2)) goto code_r0xffffffff80b101bf;
      switch(param_2[2]) {
      case 9:
        if (*(long *)(param_2 + 6) != 4) {
code_r0xffffffff80b1094d:
          uVar11 = 0x16;
          goto code_r0xffffffff80b10952;
        }
        puStack_40 = &UNK_ffffffff80b1093e;
        uVar11 = sooptcopyin(param_2,(long)alStack_78 + 0x4c,4,4);
        if ((int)uVar11 != 0) goto code_r0xffffffff80b10952;
        uVar8 = (uint)((ulong)unaff_RBX >> 0x20);
        if (uRamffffffff837776e0 < uVar8) goto code_r0xffffffff80b1094d;
        lVar16 = 0;
        if (uVar8 != 0) {
          puStack_40 = &UNK_ffffffff80b10978;
          lVar16 = func_0xffffffff806c2c80(uVar8 & 0xffff);
          puStack_40 = &UNK_ffffffff80b10980;
          iVar9 = func_0xffffffff80e62f20();
          if (iVar9 == 0) {
code_r0xffffffff80b109b3:
            uVar11 = 0x16;
            if (lVar16 == 0) goto code_r0xffffffff80b10952;
            uVar8 = *(uint *)(lVar16 + 0x78);
          }
          else {
            puStack_40 = &UNK_ffffffff80b10989;
            iVar9 = func_0xffffffff8040a0d0();
            if (lVar16 == 0 || iVar9 == 0) goto code_r0xffffffff80b109b3;
            uVar8 = *(uint *)(lVar16 + 0x78);
            if ((uVar8 & 0x1000000) != 0) {
              puStack_40 = &UNK_ffffffff80b109b0;
              lVar16 = func_0xffffffff806c2ba0(0x2000000);
              goto code_r0xffffffff80b109b3;
            }
          }
          uVar11 = 0x31;
          if (-1 < (short)uVar8) goto code_r0xffffffff80b10952;
        }
        puStack_40 = &UNK_ffffffff80b109d2;
        plVar22 = (long *)func_0xffffffff80b10a00(lVar13);
        *plVar22 = lVar16;
        puStack_40 = &UNK_ffffffff80b109e8;
        func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
        uVar11 = 0;
code_r0xffffffff80b10952:
        if (___stack_chk_guard != lVar17) {
          puStack_40 = &UNK_ffffffff80b109f4;
          func_0xffffffff80909b60();
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        return uVar11;
      case 10:
        uVar11 = 0x16;
        if (*(long *)(param_2 + 6) != 4) goto code_r0xffffffff80b101bf;
        puStack_1d0 = &UNK_ffffffff80b0ff2f;
        uVar11 = sooptcopyin(param_2,auStack_180,4,4);
        if (((int)uVar11 != 0) || (uVar11 = 0x16, auStack_180[0] - 0x100 < 0xfffffeff))
        goto code_r0xffffffff80b101bf;
        if (auStack_180[0] == 0xffffffff) {
          auStack_180[0] = uRamffffffff82794204;
        }
        puStack_1d0 = &UNK_ffffffff80b0ff6d;
        lVar16 = func_0xffffffff80b10a00(lVar13);
        *(undefined1 *)(lVar16 + 8) = (undefined1)auStack_180[0];
        break;
      case 0xb:
        uVar11 = 0x16;
        if (*(long *)(param_2 + 6) != 4) goto code_r0xffffffff80b101bf;
        puStack_1d0 = &UNK_ffffffff80b0feab;
        uVar11 = sooptcopyin(param_2,auStack_180,4,4);
        if (((int)uVar11 != 0) || (uVar11 = 0x16, 1 < auStack_180[0]))
        goto code_r0xffffffff80b101bf;
        puStack_1d0 = &UNK_ffffffff80b0fecd;
        lVar16 = func_0xffffffff80b10a00(lVar13);
        *(undefined1 *)(lVar16 + 9) = (undefined1)auStack_180[0];
        break;
      case 0xc:
      case 0x50:
      case 0x52:
        puStack_1d0 = &UNK_ffffffff80b0fb22;
        bzero(auStack_180,0x108);
        uStack_178._0_2_ = (ushort)(byte)uStack_178;
        cStack_f7 = '\0';
        iVar9 = param_2[2];
        if (iVar9 == 0x52) {
          uVar27 = 0x108;
          uVar25 = 0x108;
code_r0xffffffff80b10084:
          puStack_1d0 = &UNK_ffffffff80b10089;
          uVar11 = sooptcopyin(param_2,auStack_180,uVar27,uVar25);
          if ((int)uVar11 != 0) goto code_r0xffffffff80b101bf;
          uVar11 = 0x16;
          if ((uStack_178._1_1_ != '\x1c') || ((byte)uStack_178 != '\x1c'))
          goto code_r0xffffffff80b101bf;
          if (param_2[2] == 0x52) {
            if (((cStack_f7 != '\x1c') || (cStack_f8 != '\x1c')) || ((char)puStack_f0 == -1))
            goto code_r0xffffffff80b101bf;
            puStack_1d0 = &UNK_ffffffff80b100ea;
            func_0xffffffff80dacfd0(&puStack_f0);
            uStack_f6 = 0;
            pcStack_e0 = (char *)((ulong)pcStack_e0 & 0xffffffff00000000);
          }
          uVar11 = 0x31;
          if (uRamffffffff837776e0 <= auStack_180[0] - 1) goto code_r0xffffffff80b101bf;
          uVar23 = (undefined2)auStack_180[0];
code_r0xffffffff80b1011a:
          puStack_1d0 = &UNK_ffffffff80b1011f;
          lVar16 = func_0xffffffff806c2c80(uVar23);
        }
        else {
          if (iVar9 == 0x50) {
            uVar27 = 0x88;
            uVar25 = 0x88;
            goto code_r0xffffffff80b10084;
          }
          uVar11 = 0x2d;
          if (iVar9 != 0xc) goto code_r0xffffffff80b101bf;
          puStack_1d0 = &UNK_ffffffff80b0fb6d;
          uVar11 = sooptcopyin(param_2,&uStack_1a4,0x14,0x14);
          if ((int)uVar11 != 0) goto code_r0xffffffff80b101bf;
          uStack_178 = CONCAT22(uStack_178._2_2_,0x1c1c);
          uStack_168 = uStack_19c;
          uStack_170 = uStack_1a4;
          if (uStack_194 != 0) {
            uVar11 = 0x31;
            if (uRamffffffff837776e0 < uStack_194) goto code_r0xffffffff80b101bf;
            uVar23 = (undefined2)uStack_194;
            goto code_r0xffffffff80b1011a;
          }
          puStack_1d0 = &UNK_ffffffff80b10141;
          func_0xffffffff80dad0a0(&uStack_170,auStack_190,&uStack_1a8);
          puStack_1d0 = &UNK_ffffffff80b10162;
          iVar9 = func_0xffffffff809f8900
                            (*(undefined2 *)(lVar13 + 0xc2),auStack_190,uStack_1a8,0,0,alStack_78);
          lVar16 = 0;
          if (iVar9 == 0) {
            lVar16 = alStack_78[0];
          }
        }
        uVar11 = 0x16;
        if ((char)uStack_170 != -1) goto code_r0xffffffff80b101bf;
        puStack_1d0 = &UNK_ffffffff80b10180;
        lVar16 = func_0xffffffff806c2c00(lVar16);
        uVar11 = 0x31;
        if (lVar16 == 0) goto code_r0xffffffff80b101bf;
        if ((*(byte *)(lVar16 + 0x79) & 0x80) == 0) {
          puStack_1d0 = &UNK_ffffffff80b101a0;
          func_0xffffffff806c3780(lVar16);
          uVar11 = 0x31;
          goto code_r0xffffffff80b101bf;
        }
        uStack_178 = uStack_178 & 0xffff;
        uStack_160 = 0;
        puStack_1d0 = &UNK_ffffffff80b10289;
        func_0xffffffff80daced0(&uStack_170,lVar16,0);
        puStack_1d0 = &UNK_ffffffff80b10291;
        lVar17 = func_0xffffffff80b10a00(lVar13);
        puStack_1d0 = &UNK_ffffffff80b102a2;
        lVar19 = func_0xffffffff80b0e060(lVar17,lVar16,&uStack_178);
        if (lVar19 == -1) {
          uVar7 = *(ushort *)(lVar17 + 10);
          if (uVar7 == *(ushort *)(lVar17 + 0xc)) {
            puStack_1d0 = &UNK_ffffffff80b1039b;
            uVar11 = func_0xffffffff80b10f80(lVar17);
            if ((int)uVar11 != 0) goto code_r0xffffffff80b10885;
            uVar7 = *(ushort *)(lVar17 + 10);
          }
          uStack_1b8 = (ulong)uVar7;
          lStack_1c8 = uStack_1b8 * 3;
          *(undefined8 *)(*(long *)(lVar17 + 0x10) + uStack_1b8 * 8) = 0;
          *(short *)(lVar17 + 10) = *(short *)(lVar17 + 10) + 1;
          lVar19 = *(long *)(lVar17 + 0x18);
          lStack_1b0 = lVar19 + uStack_1b8 * 0x18;
          uStack_1c0 = CONCAT71(uStack_1c0._1_7_,cStack_f7);
          puStack_1d0 = &UNK_ffffffff80b103fe;
          bzero(lStack_1b0,0x18);
          lVar5 = lStack_1b0;
          *(undefined8 *)(lVar19 + lStack_1c8 * 8) = 0;
          *(undefined1 *)(lVar19 + 0x10 + lStack_1c8 * 8) = 0;
          if ((char)uStack_1c0 == '\0') {
            *(undefined1 *)(lStack_1b0 + 0x11) = 2;
code_r0xffffffff80b10686:
            puStack_1d0 = &UNK_ffffffff80b10698;
            mtx_lock_flags(0xffffffff83d9c040,0,0,0);
            puStack_1d0 = &UNK_ffffffff80b106b1;
            uVar11 = func_0xffffffff80b0e9a0(lVar16,&uStack_170,lVar5,alStack_78,0);
            if ((int)uVar11 == 0) {
              *(long *)(*(long *)(lVar17 + 0x10) + uStack_1b8 * 8) = alStack_78[0];
              puStack_1d0 = &UNK_ffffffff80b1070f;
              mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
              goto code_r0xffffffff80b1070f;
            }
            puStack_1d0 = &UNK_ffffffff80b106ca;
            mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
          }
          else {
            *(undefined1 *)(lStack_1b0 + 0x11) = 1;
            puStack_1d0 = &UNK_ffffffff80b10440;
            lVar19 = func_0xffffffff80b110b0(lStack_1b0,1,&cStack_f8);
            if (lVar19 != 0) goto code_r0xffffffff80b10686;
            uVar11 = 0xc;
          }
          *(undefined8 *)(*(long *)(lVar17 + 0x10) + uStack_1b8 * 8) = 0;
          *(short *)(lVar17 + 10) = *(short *)(lVar17 + 10) + -1;
        }
        else if (cStack_f7 == '\0') {
          uVar11 = 0x16;
        }
        else {
          uVar11 = 0x16;
          lStack_1b0 = lVar19 * 0x18 + *(long *)(lVar17 + 0x18);
          if (*(char *)(lStack_1b0 + 0x11) == '\x01') {
            uStack_1b8 = *(ulong *)(*(long *)(lVar17 + 0x10) + lVar19 * 8);
            puStack_1d0 = &UNK_ffffffff80b10302;
            lVar17 = func_0xffffffff80b0e0f0(lVar17,lVar19,&cStack_f8);
            uVar11 = 0x31;
            if (lVar17 != 0) goto code_r0xffffffff80b10885;
            if (cStack_f7 != '\0') {
              puStack_1d0 = &UNK_ffffffff80b10335;
              lVar17 = func_0xffffffff80b110b0(lStack_1b0,1,&cStack_f8);
              if (lVar17 == 0) {
                uVar11 = 0xc;
                goto code_r0xffffffff80b10885;
              }
            }
            puStack_1d0 = &UNK_ffffffff80b10350;
            mtx_lock_flags(0xffffffff83d9c040,0,0,0);
            puStack_1d0 = &UNK_ffffffff80b10363;
            uVar11 = func_0xffffffff80b0ec10(uStack_1b8,lStack_1b0);
            if ((int)uVar11 != 0) {
              puStack_1d0 = &UNK_ffffffff80b10380;
              mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
code_r0xffffffff80b10863:
              lVar17 = lStack_1b0;
              puStack_1d0 = &UNK_ffffffff80b10872;
              func_0xffffffff80b111d0(lStack_1b0);
              puStack_1d0 = &UNK_ffffffff80b1087a;
              func_0xffffffff80b112c0(lVar17);
              goto code_r0xffffffff80b10885;
            }
            puStack_1d0 = &UNK_ffffffff80b10842;
            uVar8 = func_0xffffffff808b1aa0(uStack_1b8,0);
            uVar11 = (ulong)uVar8;
            puStack_1d0 = &UNK_ffffffff80b10857;
            mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
            if (uVar8 != 0) goto code_r0xffffffff80b10863;
code_r0xffffffff80b1070f:
            puStack_1d0 = &UNK_ffffffff80b1071b;
            func_0xffffffff80b113b0(lStack_1b0);
            uVar11 = 0;
          }
        }
code_r0xffffffff80b10885:
        puStack_1d0 = &UNK_ffffffff80b10895;
        func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
        puStack_1d0 = &UNK_ffffffff80b1089d;
        func_0xffffffff806c3780(lVar16);
        goto code_r0xffffffff80b101bf;
      case 0xd:
      case 0x51:
      case 0x53:
        puStack_1d0 = &UNK_ffffffff80b0fbd8;
        bzero(auStack_180,0x108);
        uStack_178._0_2_ = (ushort)(byte)uStack_178;
        cStack_f7 = '\0';
        iVar9 = param_2[2];
        if (iVar9 == 0x53) {
          uVar27 = 0x108;
          uVar25 = 0x108;
code_r0xffffffff80b0ffef:
          puStack_1d0 = &UNK_ffffffff80b0fff4;
          uVar11 = sooptcopyin(param_2,auStack_180,uVar27,uVar25);
          if ((int)uVar11 != 0) goto code_r0xffffffff80b101bf;
          uVar11 = 0x16;
          if ((uStack_178._1_1_ != '\x1c') || ((byte)uStack_178 != '\x1c'))
          goto code_r0xffffffff80b101bf;
          if (param_2[2] == 0x53) {
            if (((cStack_f7 != '\x1c') || (cStack_f8 != '\x1c')) || ((char)puStack_f0 == -1))
            goto code_r0xffffffff80b101bf;
            puStack_1d0 = &UNK_ffffffff80b10055;
            func_0xffffffff80dacfd0(&puStack_f0);
          }
          uStack_178 = uStack_178 & 0xffff;
          uStack_160 = 0;
          uVar8 = auStack_180[0];
        }
        else {
          if (iVar9 == 0x51) {
            uVar27 = 0x88;
            uVar25 = 0x88;
            goto code_r0xffffffff80b0ffef;
          }
          uVar11 = 0x2d;
          if (iVar9 != 0xd) goto code_r0xffffffff80b101bf;
          puStack_1d0 = &UNK_ffffffff80b0fc23;
          uVar11 = sooptcopyin(param_2,&uStack_1a4,0x14,0x14);
          if ((int)uVar11 != 0) goto code_r0xffffffff80b101bf;
          uStack_178 = 0x1c1c;
          uStack_168 = uStack_19c;
          uStack_170 = uStack_1a4;
          uStack_160 = 0;
          uVar8 = uStack_194;
          if (uStack_194 == 0) {
            puStack_1d0 = &UNK_ffffffff80b0fc86;
            func_0xffffffff80dad0a0(&uStack_170,auStack_190,&uStack_1a8);
            puStack_1d0 = &UNK_ffffffff80b0fca4;
            iVar9 = func_0xffffffff809f8900
                              (*(undefined2 *)(lVar13 + 0xc2),auStack_190,uStack_1a8,0,0,alStack_78)
            ;
            if (alStack_78[0] == 0 || iVar9 != 0) {
              uVar8 = uStack_194;
            }
            else {
              uVar8 = (uint)*(ushort *)(alStack_78[0] + 0x5c);
              uStack_194 = (uint)*(ushort *)(alStack_78[0] + 0x5c);
            }
          }
        }
        uVar11 = 0x16;
        if ((char)uStack_170 != -1) goto code_r0xffffffff80b101bf;
        if (uVar8 == 0) {
          puStack_1d0 = &UNK_ffffffff80b10232;
          iVar9 = func_0xffffffff80dacc80(&uStack_178,1);
          uVar11 = 0x31;
          if (iVar9 != 0) goto code_r0xffffffff80b101bf;
          if (uStack_170._2_2_ == 0) {
            puStack_1d0 = &UNK_ffffffff80b10480;
            lVar16 = func_0xffffffff80b10f00(lVar13,&uStack_178);
          }
          else {
            puStack_1d0 = &UNK_ffffffff80b10259;
            lVar16 = func_0xffffffff806c2c80(uStack_170._2_2_ << 8 | uStack_170._2_2_ >> 8);
          }
          uVar11 = 0x31;
          if (lVar16 == 0) goto code_r0xffffffff80b101bf;
        }
        else {
          uVar11 = 0x31;
          if (uRamffffffff837776e0 < uVar8) goto code_r0xffffffff80b101bf;
          puStack_1d0 = &UNK_ffffffff80b101ff;
          lVar16 = func_0xffffffff806c2c80(uVar8 & 0xffff);
          uVar11 = 0x31;
          if (lVar16 == 0) goto code_r0xffffffff80b101bf;
          puStack_1d0 = &UNK_ffffffff80b1021d;
          func_0xffffffff80daced0(&uStack_170,lVar16,0);
        }
        puStack_1d0 = &UNK_ffffffff80b10499;
        lVar17 = func_0xffffffff80b10a00(lVar13);
        puStack_1d0 = &UNK_ffffffff80b104aa;
        uVar18 = func_0xffffffff80b0e060(lVar17,lVar16,&uStack_178);
        if (uVar18 == 0xffffffffffffffff) {
          uVar11 = 0x31;
        }
        else {
          lVar16 = uVar18 * 0x18 + *(long *)(lVar17 + 0x18);
          uVar25 = *(undefined8 *)(*(long *)(lVar17 + 0x10) + uVar18 * 8);
          if (cStack_f7 == '\0') {
            lStack_1b0 = (ulong)lStack_1b0._1_7_ << 8;
            puStack_1d0 = &UNK_ffffffff80b105ac;
            uStack_1b8 = uVar18;
            func_0xffffffff80b0f5d0(lVar16);
            puStack_1d0 = &UNK_ffffffff80b105be;
            mtx_lock_flags(0xffffffff83d9c040,0,0,0);
            puStack_1d0 = &UNK_ffffffff80b105c9;
            func_0xffffffff80b0f290(uVar25,lVar16);
            puStack_1d0 = &UNK_ffffffff80b105db;
            mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
code_r0xffffffff80b105db:
            puStack_1d0 = &UNK_ffffffff80b105e3;
            func_0xffffffff80b113b0(lVar16);
            puStack_1d0 = &UNK_ffffffff80b105eb;
            func_0xffffffff80b112c0(lVar16);
            if ((char)lStack_1b0 == '\0') {
              uVar11 = 0;
              if (uStack_1b8 + 1 < (ulong)*(ushort *)(lVar17 + 10)) {
                lVar16 = uStack_1b8 * 0x18;
                uVar20 = uStack_1b8;
                do {
                  *(undefined8 *)(*(long *)(lVar17 + 0x10) + uVar20 * 8) =
                       *(undefined8 *)(*(long *)(lVar17 + 0x10) + 8 + uVar20 * 8);
                  lVar19 = *(long *)(lVar17 + 0x18);
                  *(undefined8 *)(lVar19 + 0x10 + lVar16) = *(undefined8 *)(lVar19 + 0x28 + lVar16);
                  *(undefined8 *)(lVar19 + 8 + lVar16) = *(undefined8 *)(lVar19 + 0x20 + lVar16);
                  *(undefined8 *)(lVar19 + lVar16) = *(undefined8 *)(lVar19 + 0x18 + lVar16);
                  uVar18 = uVar20 + 1;
                  uVar21 = uVar20 + 2;
                  lVar16 = lVar16 + 0x18;
                  uVar20 = uVar18;
                } while (uVar21 < *(ushort *)(lVar17 + 10));
              }
              else {
                uVar18 = uStack_1b8;
              }
              lStack_1b0 = *(long *)(lVar17 + 0x18);
              puStack_1d0 = &UNK_ffffffff80b10743;
              bzero(lStack_1b0 + uVar18 * 0x18,0x18);
              *(undefined8 *)(lStack_1b0 + uVar18 * 0x18) = 0;
              *(undefined2 *)(lStack_1b0 + 0x10 + uVar18 * 0x18) = 0x200;
              *(short *)(lVar17 + 10) = *(short *)(lVar17 + 10) + -1;
            }
            else {
              uVar11 = 0;
            }
          }
          else {
            uVar11 = 0x31;
            uStack_1c0 = uVar25;
            if (*(char *)(lVar16 + 0x10) != '\x02') {
              lStack_1b0 = CONCAT71(lStack_1b0._1_7_,cStack_f7);
              puStack_1d0 = &UNK_ffffffff80b1050e;
              uStack_1b8 = uVar18;
              lVar19 = func_0xffffffff80b0e0f0(lVar17,uVar18,&cStack_f8);
              if (lVar19 != 0) {
                lStack_50 = lStack_e8;
                puStack_58 = puStack_f0;
                puStack_1d0 = &UNK_ffffffff80b1053c;
                lVar19 = func_0xffffffff80b0de20(lVar16,alStack_78);
                if (lVar19 == 0) {
                  uVar11 = 2;
                }
                else {
                  *(undefined1 *)(lVar19 + 0x31) = 0;
                  puStack_1d0 = &UNK_ffffffff80b1055b;
                  mtx_lock_flags(0xffffffff83d9c040,0,0,0);
                  puStack_1d0 = &UNK_ffffffff80b1056a;
                  uVar11 = func_0xffffffff80b0ec10(uStack_1c0,lVar16);
                  if ((int)uVar11 == 0) {
                    puStack_1d0 = &UNK_ffffffff80b10777;
                    uVar8 = func_0xffffffff808b1aa0(uStack_1c0,0);
                    uVar11 = (ulong)uVar8;
                    puStack_1d0 = &UNK_ffffffff80b1078c;
                    mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
                    if (uVar8 == 0) goto code_r0xffffffff80b105db;
                  }
                  else {
                    puStack_1d0 = &UNK_ffffffff80b10587;
                    mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
                  }
                  puStack_1d0 = &UNK_ffffffff80b1079f;
                  func_0xffffffff80b111d0(lVar16);
                  puStack_1d0 = &UNK_ffffffff80b107a7;
                  func_0xffffffff80b112c0(lVar16);
                }
              }
            }
          }
        }
        puStack_1d0 = &UNK_ffffffff80b107ba;
        func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
      default:
        goto code_r0xffffffff80b101bf;
      case 0x4a:
        puStack_f0 = &UNK_ffffffff80b10ba2;
        uVar11 = sooptcopyin(param_2,&uStack_d0,0x98,0x98);
        if (((((int)uVar11 != 0) || (uVar11 = 0x37, 0x80 < uStack_c8)) ||
            (uVar11 = 0x16, uStack_cc - 3 < 0xfffffffe)) ||
           (((cStack_bf != '\x1c' || (cStack_c0 != '\x1c')) || (acStack_b8[0] != -1))))
        goto code_r0xffffffff80b10e89;
        uStack_be = 0;
        uVar11 = 0x31;
        if (uRamffffffff837776e0 <= uStack_d0 - 1) goto code_r0xffffffff80b10e89;
        puStack_f0 = &UNK_ffffffff80b10c28;
        lVar16 = func_0xffffffff806c2c80((short)uStack_d0);
        uVar11 = 0x31;
        if (lVar16 == 0) goto code_r0xffffffff80b10e89;
        puStack_f0 = &UNK_ffffffff80b10c4a;
        func_0xffffffff80daced0(acStack_b8,lVar16,0);
        if ((ulong)uStack_c8 != 0) {
          puStack_f0 = &UNK_ffffffff80b10c6a;
          pcVar14 = (char *)malloc((ulong)uStack_c8 << 7,0xffffffff82e3cb40,2);
          puStack_f0 = &UNK_ffffffff80b10c83;
          uVar11 = func_0xffffffff80b11430(puStack_40,pcVar14,(ulong)uStack_c8 << 7);
          if ((int)uVar11 != 0) {
            puStack_f0 = &UNK_ffffffff80b10c99;
            free(pcVar14,0xffffffff82e3cb40);
            goto code_r0xffffffff80b10e89;
          }
          pcStack_e0 = pcVar14;
        }
        puStack_f0 = &UNK_ffffffff80b10cb9;
        lVar17 = func_0xffffffff80b10a00(lVar13);
        puStack_f0 = &UNK_ffffffff80b10cca;
        lVar16 = func_0xffffffff80b0e060(lVar17,lVar16,&cStack_c0);
        if ((lVar16 == -1) || (lVar19 = *(long *)(lVar17 + 0x18), lVar19 == 0)) {
          uVar11 = 0x31;
          if (uStack_c8 != 0) {
            puStack_f0 = &UNK_ffffffff80b10e12;
            free(pcStack_e0,0xffffffff82e3cb40);
          }
        }
        else {
          lVar17 = *(long *)(*(long *)(lVar17 + 0x10) + lVar16 * 8);
          *(undefined1 *)(lVar19 + 0x11 + lVar16 * 0x18) = (undefined1)uStack_cc;
          lVar19 = lVar19 + lVar16 * 0x18;
          if (uStack_c8 != 0) {
            puStack_f0 = &UNK_ffffffff80b10d19;
            lStack_e8 = lVar17;
            func_0xffffffff80b0f5d0(lVar19);
            *(undefined1 *)(lVar19 + 0x11) = (undefined1)uStack_cc;
            if (uStack_c8 != 0) {
              uVar8 = 0;
              pcVar14 = pcStack_e0;
              do {
                if (pcVar14[1] != '\x1c') {
                  uVar10 = 0x2f;
code_r0xffffffff80b10e4a:
                  puStack_f0 = &UNK_ffffffff80b10e60;
                  free(pcStack_e0,0xffffffff82e3cb40);
                  uVar18 = (ulong)uVar10;
                  goto code_r0xffffffff80b10e60;
                }
                uVar10 = 0x16;
                if ((*pcVar14 != '\x1c') || (pcVar14[8] == -1)) goto code_r0xffffffff80b10e4a;
                puStack_f0 = &UNK_ffffffff80b10d65;
                func_0xffffffff80dacfd0(pcVar14 + 8);
                puStack_f0 = &UNK_ffffffff80b10d77;
                uVar10 = func_0xffffffff80b11480(lVar19,pcVar14,&uStack_d8);
                if (uVar10 != 0) goto code_r0xffffffff80b10e4a;
                uVar8 = uVar8 + 1;
                pcVar14 = pcVar14 + 0x80;
                *(undefined1 *)(uStack_d8 + 0x31) = *(undefined1 *)(lVar19 + 0x11);
              } while (uVar8 < uStack_c8);
            }
            puStack_f0 = &UNK_ffffffff80b10db1;
            free(pcStack_e0,0xffffffff82e3cb40);
            lVar17 = lStack_e8;
          }
          puStack_f0 = &UNK_ffffffff80b10dca;
          mtx_lock_flags(0xffffffff83d9c040,0,0,0);
          puStack_f0 = &UNK_ffffffff80b10dd5;
          uVar8 = func_0xffffffff80b0ec10(lVar17,lVar19);
          if (uVar8 == 0) {
            uVar11 = 0;
            puStack_f0 = &UNK_ffffffff80b10e21;
            uVar8 = func_0xffffffff808b1aa0(lVar17,0);
            puStack_f0 = &UNK_ffffffff80b10e36;
            mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
            uVar18 = (ulong)uVar8;
            if (uVar8 != 0) goto code_r0xffffffff80b10e60;
            puStack_f0 = &UNK_ffffffff80b10e43;
            func_0xffffffff80b113b0(lVar19);
          }
          else {
            puStack_f0 = &UNK_ffffffff80b10dee;
            mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
            uVar18 = (ulong)uVar8;
code_r0xffffffff80b10e60:
            uVar11 = uVar18;
            puStack_f0 = &UNK_ffffffff80b10e68;
            func_0xffffffff80b111d0(lVar19);
          }
          puStack_f0 = &UNK_ffffffff80b10e73;
          func_0xffffffff80b112c0(lVar19);
        }
        puStack_f0 = &UNK_ffffffff80b10e86;
        func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
code_r0xffffffff80b10e89:
        if (___stack_chk_guard != uStack_38) {
          puStack_f0 = &UNK_ffffffff80b10eaa;
          func_0xffffffff80909b60();
                    /* WARNING: Does not return */
          pcVar4 = (code *)invalidInstructionException();
          (*pcVar4)();
        }
        return uVar11;
      case 0x54:
      case 0x55:
        puStack_1d0 = &UNK_ffffffff80b0fce0;
        bzero(auStack_180,0x108);
        uVar11 = 0x2d;
        if ((param_2[2] & 0xfffffffeU) != 0x54) goto code_r0xffffffff80b101bf;
        puStack_1d0 = &UNK_ffffffff80b0fd0e;
        uVar11 = sooptcopyin(param_2,auStack_180,0x108,0x108);
        if ((int)uVar11 != 0) goto code_r0xffffffff80b101bf;
        uVar11 = 0x16;
        if ((((uStack_178._1_1_ != '\x1c') || ((byte)uStack_178 != '\x1c')) || (cStack_f7 != '\x1c')
            ) || ((cStack_f8 != '\x1c' ||
                  (uVar11 = 0x31, uRamffffffff837776e0 <= auStack_180[0] - 1))))
        goto code_r0xffffffff80b101bf;
        puStack_1d0 = &UNK_ffffffff80b0fd71;
        uVar25 = func_0xffffffff806c2c80((short)auStack_180[0]);
        uVar11 = 0x16;
        if ((char)uStack_170 != -1) goto code_r0xffffffff80b101bf;
        lStack_1b0 = CONCAT44(lStack_1b0._4_4_,param_2[2]);
        puStack_1d0 = &UNK_ffffffff80b0fda8;
        func_0xffffffff80daced0(&uStack_170,uVar25,0);
        puStack_1d0 = &UNK_ffffffff80b0fdb0;
        lVar16 = func_0xffffffff80b10a00(lVar13);
        puStack_1d0 = &UNK_ffffffff80b0fdc1;
        lVar17 = func_0xffffffff80b0e060(lVar16,uVar25,&uStack_178);
        if ((lVar17 == -1) || (lVar19 = *(long *)(lVar16 + 0x18), lVar19 == 0)) {
          uVar11 = 0x31;
        }
        else {
          uStack_1b8 = lVar17 * 3;
          uVar11 = 0x16;
          if (*(char *)(lVar19 + 0x10 + lVar17 * 0x18) == '\x02') {
            lStack_1c8 = *(long *)(*(long *)(lVar16 + 0x10) + lVar17 * 8);
            uStack_1c0 = CONCAT71(uStack_1c0._1_7_,(int)lStack_1b0 == 0x54);
            puStack_1d0 = &UNK_ffffffff80b0fe24;
            lVar16 = func_0xffffffff80b0e0f0(lVar16,lVar17,&cStack_f8);
            uVar11 = 0x31;
            if ((bool)(char)uStack_1c0 != (lVar16 != 0)) {
              lVar19 = lVar19 + uStack_1b8 * 8;
              if ((int)lStack_1b0 == 0x54) {
                puStack_1d0 = &UNK_ffffffff80b0fe68;
                lVar16 = func_0xffffffff80b110b0(lVar19,2,&cStack_f8);
                if (lVar16 != 0) goto code_r0xffffffff80b107f1;
                uVar8 = 0xc;
code_r0xffffffff80b108e0:
                puStack_1d0 = &UNK_ffffffff80b108e8;
                func_0xffffffff80b111d0(lVar19);
                uVar11 = (ulong)uVar8;
              }
              else {
                lStack_50 = lStack_e8;
                puStack_58 = puStack_f0;
                puStack_1d0 = &UNK_ffffffff80b107e4;
                lVar16 = func_0xffffffff80b0de20(lVar19,alStack_78);
                if (lVar16 == 0) {
                  uVar8 = 2;
                  goto code_r0xffffffff80b108e0;
                }
                *(undefined1 *)(lVar16 + 0x31) = 0;
code_r0xffffffff80b107f1:
                puStack_1d0 = &UNK_ffffffff80b10803;
                mtx_lock_flags(0xffffffff83d9c040,0,0,0);
                puStack_1d0 = &UNK_ffffffff80b10812;
                uVar8 = func_0xffffffff80b0ec10(lStack_1c8,lVar19);
                if (uVar8 != 0) {
                  puStack_1d0 = &UNK_ffffffff80b1082f;
                  mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
                  goto code_r0xffffffff80b108e0;
                }
                uVar11 = 0;
                puStack_1d0 = &UNK_ffffffff80b108b6;
                uVar8 = func_0xffffffff808b1aa0(lStack_1c8,0);
                puStack_1d0 = &UNK_ffffffff80b108cb;
                mtx_unlock_flags(0xffffffff83d9c040,0,0,0);
                if (uVar8 != 0) goto code_r0xffffffff80b108e0;
                puStack_1d0 = &UNK_ffffffff80b108d8;
                func_0xffffffff80b113b0(lVar19);
              }
              puStack_1d0 = &UNK_ffffffff80b108f3;
              func_0xffffffff80b112c0(lVar19);
            }
          }
        }
        puStack_1d0 = &UNK_ffffffff80b1046d;
        func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
        goto code_r0xffffffff80b101bf;
      }
      puStack_1d0 = &UNK_ffffffff80b0ff8a;
      func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
      uVar11 = 0;
code_r0xffffffff80b101bf:
      if (___stack_chk_guard != uStack_38) {
        puStack_1d0 = &UNK_ffffffff80b108fd;
        func_0xffffffff80909b60();
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      return uVar11;
    case 10:
      uVar11 = sooptcopyin(param_2,auStack_848,4,4);
      if ((int)uVar11 != 0) break;
      func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
      if (auStack_848._0_4_ == 2) {
        uVar8 = *(uint *)(lVar13 + 0x6c) & 0xffffffcf | 0x20;
code_r0xffffffff80840f53:
        uVar11 = 0;
        *(uint *)(lVar13 + 0x6c) = uVar8;
      }
      else {
        if (auStack_848._0_4_ == 1) {
          uVar8 = *(uint *)(lVar13 + 0x6c) & 0xffffffcf | 0x10;
          goto code_r0xffffffff80840f53;
        }
        uVar11 = 0x16;
        if (auStack_848._0_4_ == 0) {
          *(byte *)(lVar13 + 0x6c) = *(byte *)(lVar13 + 0x6c) & 0xcf;
          uVar11 = 0;
        }
      }
      func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
      break;
    case 0xf:
    case 0x10:
    case 0x12:
    case 0x13:
    case 0x14:
      uVar11 = 0x16;
      if ((iVar2 != 4) || (uVar11 = sooptcopyin(param_2,auStack_848,4,4), (int)uVar11 != 0)) break;
      uVar11 = 0;
      switch(iVar30) {
      case 0x13:
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar8 = *(uint *)(lVar13 + 0x6c) | 0x40010000;
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xbffeffff;
        break;
      case 0x14:
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar8 = *(uint *)(lVar13 + 0x6c) | 0x40020000;
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xbffdffff;
        break;
      case 0x15:
        goto LAB_ffffffff80840f1d;
      case 0x16:
        if ((lVar16 != 0) && (uVar11 = func_0xffffffff80d079b0(lVar16,0x1f9), (int)uVar11 != 0))
        goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar8 = *(uint *)(lVar13 + 0x6c) | 0x40040000;
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xbffbffff;
        goto code_r0xffffffff80840bab;
      case 0x17:
        if ((lVar16 != 0) && (uVar11 = func_0xffffffff80d079b0(lVar16,0x1f9), (int)uVar11 != 0))
        goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar8 = *(uint *)(lVar13 + 0x6c) | 0x40280000;
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xbfd7ffff;
code_r0xffffffff80840bab:
        if (auStack_848._0_4_ == 0) {
          uVar8 = uVar10 | 0x40000000;
        }
        *(uint *)(lVar13 + 0x6c) = uVar8;
        func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
code_r0xffffffff80840bca:
        uVar11 = 0;
        goto LAB_ffffffff80840f1d;
      case 0x18:
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar8 = *(uint *)(lVar13 + 0x6c) | 0x40100000;
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xbfefffff;
        break;
      default:
        goto code_r0xffffffff80840bca;
      }
      if (auStack_848._0_4_ == 0) {
        uVar8 = uVar10 | 0x40000000;
      }
      *(uint *)(lVar13 + 0x6c) = uVar8;
      func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
      goto LAB_ffffffff80840f1b;
    case 0x15:
      if (((long)iRamffffffff83735044 & 0x1fffffffffffffU) << 9 < (ulong)(long)iVar2) {
        printf(&UNK_ffffffff814b77b1);
        uVar11 = 0x37;
      }
      else {
        uVar11 = func_0xffffffff80715840(param_2,auStack_838);
        if (((int)uVar11 == 0) &&
           (uVar11 = func_0xffffffff80715b80(param_2,auStack_838[0]), (int)uVar11 == 0)) {
          func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
          uVar8 = func_0xffffffff80841030(lVar13 + 0x120,auStack_838[0],param_1,param_2);
          uVar11 = (ulong)uVar8;
          func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
          func_0xffffffff806336f0(auStack_838[0]);
        }
      }
      break;
    case 0x1f:
    case 0x2a:
    case 0x2c:
    case 0x2d:
    case 0x2e:
    case 0x2f:
      uVar11 = 0x16;
      if (((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) ||
         (uVar11 = sooptcopyin(param_2,auStack_838,0x800,0), (int)uVar11 != 0)) break;
      iVar9 = param_2[6];
      if (lVar16 == 0) {
        uVar25 = 0;
      }
      else {
        uVar25 = *(undefined8 *)(lVar16 + 0x140);
      }
      puVar28 = auStack_838;
      goto code_r0xffffffff80840a87;
    case 0x23:
    case 0x24:
    case 0x25:
      if ((lVar16 != 0) && (uVar11 = func_0xffffffff80d079b0(lVar16,0x1f9), (int)uVar11 != 0))
      break;
      bVar31 = lVar16 != 0;
code_r0xffffffff8084055b:
      if (iVar2 != 4) {
LAB_ffffffff80840d7a:
        uVar11 = 0x16;
        break;
      }
      uVar11 = sooptcopyin(param_2,auStack_848,4,4);
      if ((int)uVar11 != 0) break;
      switch(uVar8) {
      case 0:
        uVar11 = 0x16;
        if (auStack_848._0_4_ - 0x100 < 0xfffffeff) goto LAB_ffffffff80840f1d;
        *(short *)(lVar13 + 0x13c) = auStack_848._0_2_;
        if ((*(byte *)(lVar13 + 0x74) & 1) != 0) {
          *(char *)(lVar13 + 0x75) = auStack_848[0];
        }
      default:
        goto LAB_ffffffff80840f1b;
      case 0x17:
        if ((*(short *)(lVar13 + 0xc6) != 0) || (*(int *)(lVar13 + 0xd8) != 0))
        goto LAB_ffffffff80840d7a;
        if ((*(int *)(lVar13 + 0xdc) != 0) || (*(int *)(lVar13 + 0xe0) != 0)) {
          uVar11 = 0x16;
          goto LAB_ffffffff80840f1d;
        }
        uVar11 = 0x16;
        if (*(int *)(lVar13 + 0xe4) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        *(uint *)(lVar13 + 0x6c) =
             (uint)(auStack_848._0_4_ != 0) << 0xf | *(uint *)(lVar13 + 0x6c) & 0xffff7fff;
        func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
        if (auStack_848._0_4_ == 0) {
          bVar6 = *(byte *)(lVar13 + 0x74) | 1;
        }
        else {
          bVar6 = *(byte *)(lVar13 + 0x74) & 0xfe;
        }
        *(byte *)(lVar13 + 0x74) = bVar6;
        goto LAB_ffffffff80840f1b;
      case 0x20:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xfffeffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x10;
        break;
      case 0x21:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xfffdffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x11;
        break;
      case 0x22:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xffefffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x14;
        break;
      case 0x23:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xfffbffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x12;
        break;
      case 0x24:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xfff7ffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x13;
        break;
      case 0x25:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xffdfffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x15;
        break;
      case 0x27:
        uVar11 = 0;
        if (sVar1 == 6) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0x7fffffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x1f;
        break;
      case 0x2b:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) == 0) {
          if (bVar31) {
            uVar25 = *(undefined8 *)(lVar16 + 0x140);
          }
          else {
            uVar25 = 0;
          }
          puVar28 = (ulong *)auStack_848;
          iVar30 = 0x2f;
          iVar9 = 4;
code_r0xffffffff80840a87:
          uVar11 = ip6_pcbopt(iVar30,puVar28,iVar9,uVar25,(int)sVar1,lVar13);
        }
        goto LAB_ffffffff80840f1d;
      case 0x35:
        uVar11 = 0x16;
        if ((*(byte *)(lVar13 + 0x6f) & 0x40) != 0) goto LAB_ffffffff80840f1d;
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xffbfffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x16;
        break;
      case 0x37:
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xff7fffff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0x17;
        break;
      case 0x3c:
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x6c) & 0xffffefff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 0xc;
        break;
      case 0x3d:
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x70) & 0xffffffbf;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 6;
        goto code_r0xffffffff80840e2a;
      case 0x42:
        func_0xffffffff809e4af0(lVar13 + 0x180,0,0);
        uVar10 = *(uint *)(lVar13 + 0x70) & 0xfffffeff;
        uVar8 = (uint)(auStack_848._0_4_ != 0) << 8;
code_r0xffffffff80840e2a:
        *(uint *)(lVar13 + 0x70) = uVar8 | uVar10;
        goto code_r0xffffffff80840f08;
      }
      *(uint *)(lVar13 + 0x6c) = uVar8 | uVar10;
code_r0xffffffff80840f08:
      func_0xffffffff809e52f0(lVar13 + 0x180,0,0);
LAB_ffffffff80840f1b:
      uVar11 = 0;
      break;
    case 0x26:
    case 0x39:
    case 0x3a:
    case 0x3b:
      uVar11 = 0x16;
      if ((iVar2 == 4) && (uVar11 = sooptcopyin(param_2,auStack_848,4,4), (int)uVar11 == 0)) {
        if (lVar16 == 0) {
          uVar25 = 0;
        }
        else {
          uVar25 = *(undefined8 *)(lVar16 + 0x140);
        }
        uVar11 = ip6_pcbopt(iVar30,auStack_848,4,uVar25,(int)sVar1,lVar13);
      }
    }
    goto LAB_ffffffff80840f1d;
  }
  uVar11 = 0x2a;
  switch(iVar30 + -4) {
  case 0:
  case 10:
  case 0x17:
  case 0x20:
  case 0x21:
  case 0x22:
  case 0x23:
  case 0x24:
  case 0x25:
  case 0x27:
  case 0x35:
  case 0x37:
  case 0x3c:
  case 0x3d:
  case 0x3f:
  case 0x40:
  case 0x42:
    switch(iVar30 + -4) {
    case 0:
      uVar8 = (uint)*(short *)(lVar13 + 0x13c);
      break;
    default:
      goto code_r0xffffffff8084077d;
    case 10:
      uVar8 = 1;
      if (((*(uint *)(lVar13 + 0x6c) & 0x10) != 0) ||
         (uVar8 = 2, (*(uint *)(lVar13 + 0x6c) & 0x20) != 0)) break;
      goto code_r0xffffffff8084077d;
    case 0x17:
      uVar8 = *(uint *)(lVar13 + 0x6c) >> 0xf & 1;
      break;
    case 0x20:
      goto code_r0xffffffff808405ee;
    case 0x21:
      goto code_r0xffffffff80840627;
    case 0x22:
      goto code_r0xffffffff80840601;
    case 0x23:
      goto code_r0xffffffff80840614;
    case 0x24:
      uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x13 & 1;
      break;
    case 0x25:
      uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x15 & 1;
      break;
    case 0x27:
      uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x1f;
      break;
    case 0x35:
      uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x16 & 1;
      break;
    case 0x37:
      uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x17 & 1;
      break;
    case 0x3c:
      uVar8 = *(uint *)(lVar13 + 0x6c) >> 0xc & 1;
      break;
    case 0x3d:
      uVar23 = 0x106;
      goto code_r0xffffffff80840771;
    case 0x3f:
      uVar8 = *(uint *)(lVar13 + 0x78);
      break;
    case 0x40:
      uVar8 = *(uint *)(lVar13 + 0xa8);
      break;
    case 0x42:
      uVar23 = 0x108;
code_r0xffffffff80840771:
      uVar8 = *(uint *)(lVar13 + 0x70) >> (sbyte)uVar23 & (1 << (sbyte)((ushort)uVar23 >> 8)) - 1U;
    }
    break;
  default:
    goto LAB_ffffffff80840f1d;
  case 5:
  case 6:
  case 7:
  case 0x46:
    lVar16 = lVar13 + 0x180;
    puStack_f0 = &UNK_ffffffff80b0f68c;
    func_0xffffffff809e4af0(lVar16,0,0);
    puVar3 = *(ushort **)(*(long *)(lVar13 + 0x58) + 0x28);
    if ((puVar3[8] == 0x102) || ((*puVar3 & 0xfffe) != 2)) {
      puStack_f0 = &UNK_ffffffff80b0f6e8;
      func_0xffffffff809e52f0(lVar16,0,0);
      uVar11 = 0x2d;
      goto code_r0xffffffff80b0f6ed;
    }
    plVar22 = *(long **)(lVar13 + 0x128);
    iVar9 = param_2[2];
    if (iVar9 < 0xb) {
      if (iVar9 == 9) {
        uStack_d0 = 0;
        if ((plVar22 != (long *)0x0) && (*plVar22 != 0)) {
          uStack_d0 = (uint)*(ushort *)(*plVar22 + 0x5c);
        }
      }
      else {
        if (iVar9 != 10) goto code_r0xffffffff80b0f7f4;
        if (plVar22 == (long *)0x0) {
          uStack_d0 = uRamffffffff82794204;
        }
        else {
          uStack_d0 = (uint)*(byte *)(plVar22 + 1);
        }
      }
    }
    else {
      if (iVar9 != 0xb) {
        if (iVar9 != 0x4a) {
code_r0xffffffff80b0f7f4:
          puStack_f0 = &UNK_ffffffff80b0f800;
          func_0xffffffff809e52f0(lVar16,0,0);
          uVar11 = 0x2a;
          goto code_r0xffffffff80b0f6ed;
        }
        if (plVar22 == (long *)0x0) {
code_r0xffffffff80b0f92c:
          puStack_f0 = &UNK_ffffffff80b0f938;
          func_0xffffffff809e52f0(lVar16,0,0);
        }
        else {
          puStack_f0 = &UNK_ffffffff80b0f734;
          func_0xffffffff809e52f0(lVar16,0,0);
          puStack_f0 = &UNK_ffffffff80b0f74d;
          uVar11 = sooptcopyin(param_2,&uStack_d0,0x98,0x98);
          if (((((int)uVar11 != 0) || (uVar11 = 0x16, cStack_bf != '\x1c')) || (cStack_c0 != '\x1c')
              ) || ((acStack_b8[0] != -1 || (uVar11 = 0x31, uRamffffffff837776e0 <= uStack_d0 - 1)))
             ) goto code_r0xffffffff80b0f6ed;
          puStack_f0 = &UNK_ffffffff80b0f797;
          uVar11 = func_0xffffffff806c2c80((short)uStack_d0);
          if (uVar11 != 0) {
            puStack_f0 = &UNK_ffffffff80b0f7b8;
            uStack_d8 = uVar11;
            func_0xffffffff80daced0(acStack_b8,uVar11,0);
            puStack_f0 = &UNK_ffffffff80b0f7c4;
            func_0xffffffff809e4af0(lVar16,0,0);
            plVar29 = (long *)plVar22[2];
            if ((plVar29 != (long *)0x0) && (*(ushort *)((long)plVar22 + 10) != 0)) {
              lVar13 = (ulong)*(ushort *)((long)plVar22 + 10) * 0x18;
              pcVar14 = (char *)0x0;
              lStack_e8 = lVar13;
code_r0xffffffff80b0f874:
              lVar17 = *plVar29;
              if (lVar17 == 0) goto code_r0xffffffff80b0f864;
              if (*(ulong *)(lVar17 + 0x20) != uStack_d8) goto code_r0xffffffff80b0f864;
              puStack_f0 = &UNK_ffffffff80b0f8a6;
              pcStack_e0 = pcVar14;
              iVar9 = func_0xffffffff80460cb0(lVar17 + 0x10,acStack_b8,0x10);
              pcVar14 = pcStack_e0;
              lVar13 = lStack_e8;
              if (iVar9 != 0) goto code_r0xffffffff80b0f864;
              lVar13 = plVar22[3];
              if (lVar13 != 0) {
                if (pcStack_e0[lVar13 + 0x11] == 0) {
                  puStack_f0 = &UNK_ffffffff80b0f94e;
                  func_0xffffffff809e52f0(lVar16,0,0);
                  uVar11 = 0x23;
                  goto code_r0xffffffff80b0f6ed;
                }
                uStack_cc = (uint)(byte)pcStack_e0[lVar13 + 0x11];
                if (0x80 < uStack_c8) {
                  uStack_c8 = 0x80;
                }
                uStack_d8 = 0;
                if ((uStack_c8 == 0) || (puStack_40 == (undefined *)0x0)) {
                  puVar15 = (undefined2 *)0x0;
                }
                else {
                  puStack_f0 = &UNK_ffffffff80b0f918;
                  puVar15 = (undefined2 *)malloc(uStack_c8 << 7,0xffffffff82e3cb40,0x101);
                  if (puVar15 == (undefined2 *)0x0) {
                    puStack_f0 = &UNK_ffffffff80b0fa8b;
                    func_0xffffffff809e52f0(lVar16,0,0);
                    uVar11 = 0x37;
                    goto code_r0xffffffff80b0f6ed;
                  }
                }
                if (*(long **)(pcStack_e0 + lVar13) != (long *)0x0) {
                  uVar11 = (ulong)uStack_c8;
                  plVar22 = *(long **)(pcStack_e0 + lVar13);
                  do {
                    plVar29 = plVar22;
                    plVar22 = (long *)*plVar29;
                  } while (plVar22 != (long *)0x0);
                  uStack_d8 = 0;
                  puVar24 = puVar15;
                  do {
                    do {
                      while( true ) {
                        if (((((char)plVar29[6] != '\0') &&
                             ((char)plVar29[6] == pcStack_e0[lVar13 + 0x10])) &&
                            (uStack_d8 = (ulong)((int)uStack_d8 + 1), puVar15 != (undefined2 *)0x0))
                           && (uVar11 != 0)) {
                          *puVar24 = 0x1c1c;
                          uVar11 = uVar11 - 1;
                          lVar17 = plVar29[5];
                          *(long *)(puVar24 + 4) = plVar29[4];
                          *(long *)(puVar24 + 8) = lVar17;
                          puVar24[1] = 0;
                          puVar24 = puVar24 + 0x40;
                        }
                        plVar22 = (long *)plVar29[1];
                        if ((long *)plVar29[1] == (long *)0x0) break;
                        do {
                          plVar29 = plVar22;
                          plVar22 = (long *)*plVar29;
                        } while ((long *)*plVar29 != (long *)0x0);
                      }
                      plVar22 = (long *)plVar29[2];
                      plVar26 = plVar29;
                    } while ((plVar22 != (long *)0x0) &&
                            (bVar31 = plVar29 == (long *)*plVar22, plVar29 = plVar22, bVar31));
                    do {
                      plVar29 = (long *)plVar26[2];
                      if (plVar29 == (long *)0x0) goto code_r0xffffffff80b0fa1b;
                      bVar31 = plVar26 == (long *)plVar29[1];
                      plVar26 = plVar29;
                    } while (bVar31);
                  } while( true );
                }
code_r0xffffffff80b0fa1b:
                puStack_f0 = &UNK_ffffffff80b0fa27;
                func_0xffffffff809e52f0(lVar16,0,0);
                if (puVar15 != (undefined2 *)0x0) {
                  puStack_f0 = &UNK_ffffffff80b0fa42;
                  uVar8 = func_0xffffffff80b10eb0(puVar15,puStack_40,(ulong)uStack_c8 << 7);
                  uVar11 = (ulong)uVar8;
                  puStack_f0 = &UNK_ffffffff80b0fa54;
                  free(puVar15,0xffffffff82e3cb40);
                  if (uVar8 != 0) goto code_r0xffffffff80b0f6ed;
                }
                uVar25 = 0x98;
                uStack_c8 = (uint)uStack_d8;
                goto code_r0xffffffff80b0f857;
              }
            }
            goto code_r0xffffffff80b0f92c;
          }
        }
        uVar11 = 0x31;
        goto code_r0xffffffff80b0f6ed;
      }
      if (plVar22 == (long *)0x0) {
        uStack_d0 = uRamffffffff8278f7e0;
      }
      else {
        uStack_d0 = (uint)*(byte *)((long)plVar22 + 9);
      }
    }
    puStack_f0 = &UNK_ffffffff80b0f84b;
    func_0xffffffff809e52f0(lVar16,0,0);
    uVar25 = 4;
code_r0xffffffff80b0f857:
    puStack_f0 = &UNK_ffffffff80b0f85f;
    uVar11 = func_0xffffffff80715050(param_2,&uStack_d0,uVar25);
code_r0xffffffff80b0f6ed:
    if (___stack_chk_guard != uStack_38) {
      puStack_f0 = &UNK_ffffffff80b0fa9a;
      func_0xffffffff80909b60();
                    /* WARNING: Does not return */
      pcVar4 = (code *)invalidInstructionException();
      (*pcVar4)();
    }
    return uVar11;
  case 0xf:
code_r0xffffffff808405ee:
    uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x10 & 1;
    break;
  case 0x10:
code_r0xffffffff80840627:
    uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x11 & 1;
    break;
  case 0x12:
code_r0xffffffff80840614:
    uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x12 & 1;
    break;
  case 0x13:
    uVar8 = (uint)((*(byte *)(lVar13 + 0x6e) & 0x28) != 0);
    break;
  case 0x14:
code_r0xffffffff80840601:
    uVar8 = *(uint *)(lVar13 + 0x6c) >> 0x14 & 1;
    break;
  case 0x15:
    param_2[6] = 0;
    param_2[7] = 0;
    goto LAB_ffffffff80840f1b;
  case 0x1f:
  case 0x26:
  case 0x2a:
  case 0x2c:
  case 0x2d:
  case 0x2e:
  case 0x2f:
  case 0x39:
  case 0x3a:
  case 0x3b:
    lVar16 = lVar13 + 0x180;
    uStack_850 = uStack_850 & 0xffffffff00000000;
    uStack_840 = 0xffffffff;
    auStack_848._4_4_ = 0xffffffff;
    func_0xffffffff809e5500(lVar16,0,0);
    if (0x1c < iVar30 - 0x23U) {
code_r0xffffffff8084082e:
      func_0xffffffff809e5b10(lVar16,0,0);
      uVar11 = 0x2a;
      goto LAB_ffffffff80840f1d;
    }
    lVar13 = *(long *)(lVar13 + 0x120);
    switch(iVar30) {
    case 0x23:
      if (lVar13 != 0) {
        puVar28 = *(ulong **)(lVar13 + 0x68);
code_r0xffffffff80840867:
        if (puVar28 != (ulong *)0x0) {
          uVar11 = (ulong)*(byte *)((long)puVar28 + 1) * 8 + 8;
          goto code_r0xffffffff80840977;
        }
      }
      break;
    default:
      goto code_r0xffffffff8084082e;
    case 0x2a:
      puVar12 = (ulong *)(lVar13 + 0xc4);
      puVar28 = (ulong *)&uStack_840;
      goto code_r0xffffffff80840898;
    case 0x2e:
      if ((lVar13 == 0) || (*(long *)(lVar13 + 0x10) == 0)) {
        puVar28 = auStack_838;
        uVar11 = 0x14;
        bzero(puVar28,0x14);
      }
      else {
        puVar28 = auStack_838;
        uVar11 = 0x14;
        bcopy(*(long *)(lVar13 + 0x10),puVar28,0x14);
        func_0xffffffff80dacfd0(puVar28);
      }
      goto code_r0xffffffff80840977;
    case 0x30:
      if ((lVar13 == 0) || (puVar28 = *(ulong **)(lVar13 + 0x18), puVar28 == (ulong *)0x0)) break;
      uVar11 = (ulong)(byte)*puVar28;
      goto code_r0xffffffff80840977;
    case 0x31:
      if (lVar13 != 0) {
        puVar28 = *(ulong **)(lVar13 + 0x60);
        goto code_r0xffffffff80840867;
      }
      break;
    case 0x32:
      if (lVar13 != 0) {
        puVar28 = *(ulong **)(lVar13 + 0xb8);
        goto code_r0xffffffff80840867;
      }
      break;
    case 0x33:
      if (lVar13 != 0) {
        puVar28 = *(ulong **)(lVar13 + 0x70);
        goto code_r0xffffffff80840867;
      }
      break;
    case 0x3d:
      if ((lVar13 == 0) || (*(int *)(lVar13 + 0xc0) < 0)) {
        puVar28 = &uStack_850;
      }
      else {
        puVar28 = (ulong *)(lVar13 + 0xc0);
      }
      goto code_r0xffffffff80840971;
    case 0x3e:
      if ((lVar13 == 0) || (uStack_83c = 1, (*(byte *)(lVar13 + 0xcc) & 4) == 0)) {
        uStack_83c = 0;
      }
      puVar28 = (ulong *)&uStack_83c;
      goto code_r0xffffffff80840971;
    case 0x3f:
      puVar12 = (ulong *)(lVar13 + 200);
      puVar28 = (ulong *)(auStack_848 + 4);
code_r0xffffffff80840898:
      if (lVar13 != 0) {
        puVar28 = puVar12;
      }
code_r0xffffffff80840971:
      uVar11 = 4;
      goto code_r0xffffffff80840977;
    }
    uVar11 = 0;
    puVar28 = (ulong *)0x0;
code_r0xffffffff80840977:
    lVar13 = malloc(uVar11,0xffffffff82e3cb40,1);
    if (lVar13 == 0) {
      func_0xffffffff809e5b10(lVar16,0,0);
      uVar11 = 0xc;
    }
    else {
      bcopy(puVar28,lVar13,uVar11);
      func_0xffffffff809e5b10(lVar16,0,0);
      uVar8 = func_0xffffffff80715050(param_2,lVar13,uVar11);
      uVar11 = (ulong)uVar8;
      free(lVar13,0xffffffff82e3cb40);
    }
    goto LAB_ffffffff80840f1d;
  case 0x28:
    uStack_850 = 0;
    uVar11 = 0x39;
    if (((*(byte *)(param_1 + 0x10) & 2) != 0) &&
       (uVar11 = func_0xffffffff80841200(*(undefined4 *)(param_1 + 0x368),lVar13 + 200,&uStack_850),
       (int)uVar11 == 0)) {
      uVar11 = 0xffff;
      if (uStack_850 < 0xffff) {
        uVar11 = uStack_850;
      }
      bzero(auStack_838,0x20);
      uStack_81c = (undefined4)uVar11;
      uVar11 = func_0xffffffff80715050(param_2,auStack_838,0x20);
    }
    goto LAB_ffffffff80840f1d;
  }
  auStack_848._0_4_ = uVar8;
code_r0xffffffff8084077d:
  uVar11 = func_0xffffffff80715050(param_2,auStack_848,4);
LAB_ffffffff80840f1d:
  if (___stack_chk_guard != uStack_38) {
    func_0xffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar4 = (code *)invalidInstructionException();
    (*pcVar4)();
  }
  return uVar11;
code_r0xffffffff80b0f864:
  plVar29 = plVar29 + 1;
  pcVar14 = pcVar14 + 0x18;
  if ((int)lVar13 == (int)pcVar14) goto code_r0xffffffff80b0f92c;
  goto code_r0xffffffff80b0f874;
}

