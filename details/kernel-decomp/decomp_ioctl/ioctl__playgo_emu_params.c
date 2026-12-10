// ioctl__playgo_emu_params @ ffffffff80b04ef0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

ulong ioctl__playgo_emu_params
                (long param_1,long param_2,uint *param_3,undefined8 param_4,undefined8 param_5)

{
  char cVar1;
  uint *puVar2;
  code *pcVar3;
  long *plVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  ulong uVar8;
  long *plVar9;
  void *pvVar10;
  undefined8 uVar11;
  long lVar12;
  undefined8 *in_GS_OFFSET;
  uint local_60 [2];
  undefined8 local_58;
  uint local_4c;
  ulong local_48;
  uint local_3c;
  long local_38;
  
  local_38 = __stack_chk_guard;
  uVar8 = priv_check(param_5,0x2ab);
  local_4c = (uint)uVar8;
  if (local_4c != 0) goto LAB_ffffffff80b052fd;
  ref_playgo_emu_wait(&local_4c,0);
  uVar8 = (ulong)local_4c;
  if (local_4c != 0) goto LAB_ffffffff80b052fd;
  if (param_2 == 0x80109f65) {
    uVar7 = FUN_ffffffff80b05630(param_3);
  }
  else {
    uVar7 = 0x19;
    if (param_2 == 0xc0489f64) {
      plVar9 = malloc(0x70);
      pvVar10 = malloc(0x48);
      plVar9[1] = (long)pvVar10;
      pvVar10 = malloc(0x38);
      plVar9[2] = (long)pvVar10;
      pvVar10 = malloc(0x20);
      plVar9[3] = (long)pvVar10;
      local_48 = 0;
      if ((((int)param_3[0xd] < 1) || (0x800000 < *param_3)) ||
         ((byte)((byte)param_3[0xf] | 4) != 0xc)) {
LAB_ffffffff80b05238:
        uVar7 = 0x16;
LAB_ffffffff80b0523d:
        local_3c = uVar7;
LAB_ffffffff80b05240:
        FUN_ffffffff80b05b30(plVar9);
        uVar7 = local_3c;
        if (local_3c != 0) goto LAB_ffffffff80b052ae;
      }
      else {
        uVar7 = 0x3f;
        if (0x3ff < *(ushort *)((long)param_3 + 6)) goto LAB_ffffffff80b0523d;
        if ((int)param_3[0xe] < 0) {
          uVar7 = 9;
          goto LAB_ffffffff80b0523d;
        }
        puVar2 = (uint *)plVar9[1];
        pvVar10 = malloc(0xb);
        *(void **)(puVar2 + 0x10) = pvVar10;
        uVar11 = *(undefined8 *)(param_3 + 0x10);
        copyin_e46cc0(*in_GS_OFFSET,"copyinstr",0);
        local_3c = copyinstr(uVar11,pvVar10,0xb,&local_48);
        if (local_3c != 0) goto LAB_ffffffff80b05240;
        if ((0xb < local_48) ||
           (iVar5 = FUN_ffffffff80b03f40(*(undefined8 *)(puVar2 + 0x10),1,1), iVar5 == 0))
        goto LAB_ffffffff80b05238;
        iVar5 = FUN_ffffffff80b04c00(param_3[0xd],*(undefined8 *)(puVar2 + 0x10),local_60);
        uVar7 = 0x10;
        if (iVar5 == 0) goto LAB_ffffffff80b0523d;
        local_3c = (uint)(3 < DAT_ffffffff83d892c8) << 4;
        if (3 < DAT_ffffffff83d892c8) goto LAB_ffffffff80b05240;
        plVar4 = DAT_ffffffff83d892d0;
        if (param_1 != 0) {
          for (; plVar4 != (long *)0x0; plVar4 = (long *)plVar4[0xc]) {
            if (*plVar4 == param_1) goto LAB_ffffffff80b0523d;
          }
        }
        *puVar2 = *param_3;
        *(undefined2 *)((long)puVar2 + 6) = *(undefined2 *)((long)param_3 + 6);
        *(short *)(puVar2 + 1) = (short)param_3[1];
        uVar8 = (ulong)(ushort)(*(short *)((long)param_3 + 6) + 1);
        pvVar10 = malloc(uVar8);
        *(void **)(puVar2 + 8) = pvVar10;
        local_3c = FUN_ffffffff80b05840(*(undefined8 *)(param_3 + 8),pvVar10,uVar8,&local_48);
        if (local_3c != 0) goto LAB_ffffffff80b05240;
        if (local_48 - 1 != (ulong)*(ushort *)((long)param_3 + 6)) goto LAB_ffffffff80b05238;
        uVar11 = FUN_ffffffff80591e70(*(undefined8 *)(puVar2 + 8),0,0x180,&local_3c);
        *(undefined8 *)(puVar2 + 2) = uVar11;
        if (local_3c != 0) goto LAB_ffffffff80b05240;
        puVar2[0xc] = param_3[0xc];
        *(undefined8 *)(puVar2 + 10) = *(undefined8 *)(param_3 + 10);
        FUN_ffffffff80b05890(plVar9,(char)param_3[0xf]);
        lVar12 = FUN_ffffffff80b04c90(0,&local_3c,0,plVar9);
        if (local_3c != 0) goto LAB_ffffffff80b05240;
        cVar1 = *(char *)(lVar12 + 7);
        iVar5 = FUN_ffffffff80cf4b80();
        iVar6 = FUN_ffffffff80cf4bc0();
        uVar7 = 1;
        if ((((param_3[1] & 1) != 0) && (cVar1 == '\b')) ||
           ((iVar5 == 0 && ((iVar6 == 0 && ((param_3[1] & 1) != 0 || cVar1 != '\b'))))))
        goto LAB_ffffffff80b0523d;
        if (((byte)param_3[0xf] != *(byte *)(lVar12 + 7)) ||
           (*puVar2 < *(uint *)(lVar12 + 0xc) / (uint)(byte)param_3[0xf]))
        goto LAB_ffffffff80b05238;
        memcpy(plVar9[2],lVar12,0x38);
        local_3c = FUN_ffffffff80b05960(plVar9);
        if (local_3c != 0) goto LAB_ffffffff80b05240;
        if ((*(int *)(plVar9[2] + 0x14) != 0) && (uVar7 = 0x16, cVar1 == '\b'))
        goto LAB_ffffffff80b0523d;
        if (*(int *)(plVar9[2] + 0x14) != 0) {
          pvVar10 = malloc(0x20);
          plVar9[4] = (long)pvVar10;
          pvVar10 = malloc(0x20000);
          *(void **)(plVar9[4] + 0x10) = pvVar10;
          *(undefined8 *)plVar9[4] = 0xffffffffffffffff;
          *(undefined4 *)(plVar9[4] + 8) = 0;
          *(undefined8 *)(plVar9[4] + 0x18) = 0x20000;
        }
        *(int *)(plVar9 + 0xb) = iVar5;
        uVar7 = (*puVar2 + 7 >> 3) + 0x3fff & 0x3fffc000;
        pvVar10 = malloc((ulong)uVar7);
        *(void **)(puVar2 + 6) = pvVar10;
        param_3[4] = uVar7;
        puVar2[4] = uVar7;
        pvVar10 = malloc(0x400);
        plVar9[10] = (long)pvVar10;
        puVar2[0xd] = param_3[0xd];
        *plVar9 = param_1;
      }
      plVar9[0xc] = 0;
      plVar9[0xd] = (long)DAT_ffffffff83d892d8;
      *DAT_ffffffff83d892d8 = (long)plVar9;
      DAT_ffffffff83d892c8 = DAT_ffffffff83d892c8 + 1;
      DAT_ffffffff83d892d8 = plVar9 + 0xc;
      uVar7 = FUN_ffffffff80b05580(param_3);
      if (uVar7 == 0) {
        *(uint *)(plVar9 + 5) = param_3[4];
        plVar9[6] = *(long *)(param_3 + 6);
        uVar7 = 0;
      }
      else {
        local_60[0] = param_3[0xd];
        local_58 = *(undefined8 *)(param_3 + 0x10);
        FUN_ffffffff80b05630(local_60);
      }
    }
  }
LAB_ffffffff80b052ae:
  uVar8 = (ulong)uVar7;
  mtx_lock_flags(&DAT_ffffffff83d892b8,0,0,0);
  DAT_ffffffff83d892c0 = 0;
  DAT_ffffffff83d892c4 = 0;
  if (DAT_ffffffff83d892c2 != 0) {
    wakeup(&DAT_ffffffff83d892a0);
  }
  mtx_unlock_flags(&DAT_ffffffff83d892b8,0,0,0);
LAB_ffffffff80b052fd:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  return uVar8;
}

