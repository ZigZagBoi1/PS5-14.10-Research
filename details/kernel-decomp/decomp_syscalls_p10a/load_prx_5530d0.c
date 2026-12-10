// load_prx_5530d0 @ ffffffff805530d0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: A:message-prefix */

int load_prx_5530d0(undefined8 *param_1)

{
  undefined4 uVar1;
  uint uVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  code *pcVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  long lVar11;
  undefined8 uVar12;
  uint uVar13;
  undefined1 *puVar14;
  char *pcVar15;
  undefined1 *puVar16;
  long lVar17;
  long *in_GS_OFFSET;
  bool bVar18;
  bool bVar19;
  undefined1 local_8c8 [8];
  long local_8c0;
  int local_8b8;
  undefined4 uStack_8b4;
  int local_8ac;
  undefined1 local_8a8 [1024];
  undefined1 local_4a8 [1032];
  uint local_a0 [26];
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar3 = *in_GS_OFFSET;
  lVar4 = *(long *)(*(long *)(lVar3 + 8) + 1000);
  if ((lVar4 == 0) || (*(long *)(*(long *)(lVar4 + 0x10) + 0x148) == 0)) {
    FUN_ffffffff80d4aa10
              ("sys_dynlib_load_prx_1",0x129,"ERROR","this is not dynamic linked program.\n");
    iVar7 = 1;
    goto LAB_ffffffff80553177;
  }
  uVar13 = *(uint *)(param_1 + 1);
  if ((uVar13 & 0xfff8ffff) != 0) {
    FUN_ffffffff80d4aa10("sys_dynlib_load_prx_1",0x130,"ERROR","Bad flags 0x%x\n");
    iVar7 = 0x16;
    goto LAB_ffffffff80553177;
  }
  uVar12 = *param_1;
  uVar5 = *(undefined8 *)(*(long *)(lVar3 + 8) + 0xc48);
  copyin_e46cc0(lVar3,"copyinstr",0);
  iVar7 = copyinstr(uVar12,local_4a8,0x400,local_8c8);
  if (iVar7 != 0) goto LAB_ffffffff80553177;
  iVar7 = cred_8119c0(*(undefined8 *)(lVar3 + 0x140));
  if (iVar7 != 0) {
    lVar17 = 0;
    do {
      snprintf(local_8a8,0x132,"/%s%s",*(long *)(*in_GS_OFFSET + 8) + 0xa38,
               (long)&DAT_ffffffff816f7bac + (long)*(int *)((long)&DAT_ffffffff816f7bac + lVar17));
      iVar7 = strncmp(local_4a8,local_8a8,0x132);
      if (iVar7 == 0) goto LAB_ffffffff80553386;
      lVar17 = lVar17 + 4;
    } while (lVar17 != 0xa8);
    iVar7 = FUN_ffffffff80d2f990();
    bVar19 = true;
    if (iVar7 == 1) {
      local_a0[0] = 0;
      iVar7 = FUN_ffffffff80813540();
      if ((iVar7 == 1) && (iVar7 = FUN_ffffffff80d0f0a0(0x78020100,local_a0), iVar7 == 0)) {
        bVar19 = (local_a0[0] & 1) == 0;
      }
      else {
        bVar19 = false;
      }
    }
    pcVar15 = "ALLOWED";
    uVar1 = *(undefined4 *)(*(long *)(lVar3 + 8) + 0xbc);
    lVar17 = *(long *)(*in_GS_OFFSET + 8);
    if (bVar19) {
      pcVar15 = "DENIED";
    }
    lVar11 = strrchr(local_4a8,0x2f);
    puVar16 = (undefined1 *)(lVar11 + 1);
    if (lVar11 == 0) {
      puVar16 = local_4a8;
    }
    lVar11 = strrchr(puVar16,0x5c);
    puVar14 = (undefined1 *)(lVar11 + 1);
    if (lVar11 == 0) {
      puVar14 = puVar16;
    }
    printf("SUPER-4221: pid=%d proc=%s: %s to load %s\n",uVar1,lVar17 + 0x5e4,pcVar15,puVar14);
    iVar7 = 2;
    if (bVar19) goto LAB_ffffffff80553177;
  }
LAB_ffffffff80553386:
  iVar10 = *(int *)(*(long *)(lVar3 + 8) + 0x5d0);
  bzero(local_8a8,0x400);
  iVar7 = strncmp(local_4a8,"/app0/",6);
  bVar19 = true;
  if (((iVar7 == 0) && (lVar17 = FUN_ffffffff80c0d550(*(undefined8 *)(lVar3 + 8)), lVar17 != 0)) &&
     (pcVar15 = (char *)FUN_ffffffff80c0d770(lVar17), *pcVar15 != '\0')) {
    uVar12 = FUN_ffffffff80c0d770(lVar17);
    strlcpy(local_8a8,uVar12,0x400);
    iVar7 = FUN_ffffffff80556370(local_4a8,local_8a8);
    bVar19 = iVar7 != 0;
  }
  lVar17 = *(long *)(*(long *)(lVar3 + 8) + 1000);
  iVar7 = FUN_ffffffff80cf4b80();
  if ((iVar7 == 0) && (iVar7 = FUN_ffffffff80cf4bc0(), iVar7 == 0)) {
    bVar18 = false;
  }
  else if (lVar17 == 0) {
    bVar18 = false;
    printf("[KERNEL] %s: p_dynlib is not prepared\n","dynlib_is_ignore_prx_sdk_version_check");
  }
  else {
    uVar2 = *(uint *)(lVar17 + 0x15c);
    if (*(uint *)(lVar17 + 0x15c) == 0xffffffff) {
      iVar7 = FUN_ffffffff80d0f0a0(0x78024200,local_a0);
      if (iVar7 != 0) {
        bVar18 = false;
        printf("[KERNEL] %s: sceRegMgrGetInt() fails (0x%x)\n",
               "dynlib_is_ignore_prx_sdk_version_check",iVar7);
        goto LAB_ffffffff805534d0;
      }
      *(uint *)(lVar17 + 0x15c) = local_a0[0];
      uVar2 = local_a0[0];
    }
    bVar18 = uVar2 == 1;
  }
LAB_ffffffff805534d0:
  lVar17 = FUN_ffffffff80c0d550(*(undefined8 *)(lVar3 + 8));
  if (lVar17 == 0) {
    iVar8 = -1;
  }
  else {
    iVar8 = FUN_ffffffff80c0d580(lVar17);
  }
  iVar9 = strncmp(local_4a8,"/addcont",8);
  if (iVar9 == 0) {
    iVar7 = 0xd;
    if ((iVar8 != 0 || lVar17 == 0) || (iVar7 = FUN_ffffffff805934c0(local_4a8), iVar7 != 0))
    goto LAB_ffffffff80553177;
    sx_xlock(&DAT_ffffffff83f61880,0,0,0);
    local_8b8 = 0;
    iVar7 = FUN_ffffffff80d4ab10(local_4a8,&local_8b8,local_a0);
    if (iVar7 == 0) {
      if (local_8b8 == 0) goto LAB_ffffffff80553522;
    }
    else {
      local_8b8 = 0x55;
    }
    sx_xunlock(&DAT_ffffffff83f61880,0,0);
    if (local_8b8 == -0x7ffdffb0) {
      iVar7 = 0x50;
    }
    else if (local_8b8 == 0x55) {
      iVar7 = 0x55;
    }
    else {
      FUN_ffffffff80d2c550(0,0,"[KERNEL] dynlib_load_prx(): path %s  0x%x\n",local_4a8);
      iVar7 = 0x2d;
    }
    goto LAB_ffffffff80553177;
  }
LAB_ffffffff80553522:
  uVar13 = uVar13 | iVar10 == 0;
  sx_xlock(lVar4 + 0x70,0,0,0);
  if (bVar19) {
LAB_ffffffff80553590:
    iVar7 = ref_load_prx(lVar4,local_4a8,uVar13,&local_8c0);
    if (iVar7 != 0) goto LAB_ffffffff805535b3;
LAB_ffffffff80553646:
    if (((lVar17 == 0) ||
        ((((iVar8 != 0 && (iVar8 != 0x10300)) && (iVar8 != 0x10000)) ||
         (((*(byte *)(local_8c0 + 0x11d) & 0x41) != 0 || (*(int *)(local_8c0 + 0x20) != 1 || bVar18)
          ))))) || (iVar7 = FUN_ffffffff80556400(*(undefined8 *)(lVar3 + 8)), iVar7 != 0)) {
      if (*(int *)(local_8c0 + 0x20) < 2) {
        iVar10 = id_alloc(uVar5,&local_8b8);
        iVar7 = 0;
        if (iVar10 == -1) {
          iVar10 = 0x23;
          bVar19 = false;
        }
        else {
          local_8ac = iVar10 + 1;
          *(long *)(local_8c0 + 0x28) = (long)local_8ac;
          id_set(CONCAT44(uStack_8b4,local_8b8),0x2000,local_8c0,0);
          id_unlock(CONCAT44(uStack_8b4,local_8b8));
          iVar8 = FUN_ffffffff805540d0(&local_8ac,param_1[2]);
          if (iVar8 == 0) {
            bVar18 = true;
            goto LAB_ffffffff80553892;
          }
          lVar17 = id_wlock(uVar5,iVar10,0x2000,&local_8b8);
          if (lVar17 == 0) {
            FUN_ffffffff80d4aa10
                      ("sys_dynlib_load_prx_1",0x200,"WARNING",
                       "This is suspicious situation that some one else has already freed the id.Please report this message to the kernel team."
                      );
          }
          else {
            id_delete(uVar5,iVar10,CONCAT44(uStack_8b4,local_8b8));
            id_unlock(CONCAT44(uStack_8b4,local_8b8));
          }
          iVar10 = 0xe;
          bVar19 = true;
        }
        goto LAB_ffffffff8055387c;
      }
      local_8ac = *(int *)(local_8c0 + 0x28);
      iVar8 = FUN_ffffffff805540d0(&local_8ac,param_1[2]);
      iVar10 = 0xe;
      iVar7 = 0;
      bVar18 = false;
      bVar19 = false;
      if (iVar8 != 0) goto LAB_ffffffff8055387c;
    }
    else {
      iVar10 = 99;
      if (iVar9 == 0) {
        FUN_ffffffff805564d0(local_a0);
        bVar19 = false;
      }
      else {
        bVar19 = false;
      }
LAB_ffffffff8055387c:
      bVar18 = bVar19;
      unload_d51700(lVar4,local_8c0);
      iVar7 = iVar10;
    }
  }
  else {
    iVar7 = ref_load_prx(lVar4,local_8a8,uVar13,&local_8c0);
    if (iVar7 == 0) goto LAB_ffffffff80553646;
    if (iVar7 == 2) goto LAB_ffffffff80553590;
LAB_ffffffff805535b3:
    bVar18 = false;
  }
LAB_ffffffff80553892:
  sx_xunlock(lVar4 + 0x70,0,0);
  if (iVar9 == 0) {
    sx_xunlock(&DAT_ffffffff83f61880,0,0);
  }
  if (bVar18 && iVar7 == 0) {
    FUN_ffffffff806fedc0(lVar3,(long)local_8ac,0x40);
    iVar7 = 0;
  }
LAB_ffffffff80553177:
  if (__stack_chk_guard != local_38) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  return iVar7;
}

