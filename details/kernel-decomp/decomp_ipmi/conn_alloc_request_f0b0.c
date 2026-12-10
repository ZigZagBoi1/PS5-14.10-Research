// conn_alloc_request_f0b0 @ ffffffff8059f0b0  (PS5 kernel 14.22, Ghidra decompilation)


int conn_alloc_request_f0b0
              (long param_1,long *param_2,undefined8 param_3,long param_4,long *param_5,
              byte *param_6)

{
  code *pcVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  undefined8 uVar7;
  char *pcVar8;
  undefined8 uVar9;
  long *in_GS_OFFSET;
  long local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  local_40 = param_4;
  lVar4 = uma_zalloc(DAT_ffffffff8277e228,0,0x102);
  if (lVar4 == 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00fa0(0xffffffff8059f3a3,*(undefined8 *)(param_1 + 0x18));
    uVar7 = *(undefined8 *)(param_1 + 0x18);
    pcVar8 = "setupConnectRequest(%s), can not allocate ConnectRequest.";
    uVar9 = 0xc;
LAB_ffffffff8059f416:
    FUN_ffffffff80ec8050(uVar9,pcVar8,uVar7);
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  lVar5 = uma_zalloc(DAT_ffffffff8277e230,0,0x102);
  *(long *)(lVar4 + 0x70) = lVar5;
  if (lVar5 == 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00fa0(0xffffffff8059f3ca,*(undefined8 *)(param_1 + 0x18));
    uVar7 = *(undefined8 *)(param_1 + 0x18);
    pcVar8 = "setupConnectRequest(%s), can not allocate ChannelBufCtrl.";
    uVar9 = 0x10;
    goto LAB_ffffffff8059f416;
  }
  FUN_ffffffff805a78f0(lVar5);
  lVar5 = FUN_ffffffff805a7a60(*(undefined8 *)(lVar4 + 0x70),*param_2 + -0x120);
  if (lVar5 == 0) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00fa0(0xffffffff8059f3f1,*(undefined8 *)(param_1 + 0x18));
    uVar7 = *(undefined8 *)(param_1 + 0x18);
    pcVar8 = "setupConnectRequest(%s), can not allocate RequestBuf.";
    uVar9 = 0x14;
    goto LAB_ffffffff8059f416;
  }
  *(undefined8 *)(lVar4 + 0x10) = 0xffffffff;
  lVar6 = *in_GS_OFFSET;
  iVar2 = FUN_ffffffff808119c0(*(undefined8 *)(lVar6 + 0x140));
  if (iVar2 == 1) {
    *(byte *)(lVar4 + 0x16) = *(byte *)(lVar4 + 0x16) | 1;
  }
  iVar2 = FUN_ffffffff80811680(*(undefined8 *)(lVar6 + 0x140));
  if (iVar2 == 1) {
    *(byte *)(lVar4 + 0x16) = *(byte *)(lVar4 + 0x16) | 2;
  }
  *(undefined4 *)(lVar4 + 0x18) = *(undefined4 *)(param_1 + 8);
  *(undefined4 *)(lVar4 + 0x1c) = *(undefined4 *)(param_1 + 0x20);
  *(undefined4 *)(lVar4 + 0x20) = *(undefined4 *)(lVar6 + 0x9c);
  *(undefined4 *)(lVar4 + 0x24) = *(undefined4 *)(*(long *)(lVar6 + 8) + 0xbc);
  FUN_ffffffff80b67ac0(lVar4 + 0x28,*(undefined8 *)(param_1 + 0x18),0x20);
  *(undefined8 *)(lVar4 + 0x48) = 0xffffffffffffffff;
  *(long *)(lVar4 + 0x50) = param_4;
  *(undefined8 *)(lVar4 + 0x58) = 0;
  *(undefined8 *)(lVar4 + 0x60) = 0xffffffff;
  sx_xlock(*(undefined8 *)(param_1 + 0x28),0,0,0);
  *(undefined8 *)(lVar4 + 0x68) = *(undefined8 *)(param_1 + 0x28);
  *(undefined4 *)(lVar4 + 0x78) = *(undefined4 *)(*(long *)(lVar6 + 8) + 0xbc);
  *(undefined4 *)(lVar4 + 0x80) = *(undefined4 *)(*(long *)(param_1 + 0x28) + 0x58);
  *(undefined8 *)(lVar4 + 0x88) = *(undefined8 *)(*(long *)(param_1 + 0x28) + 0x60);
  *(undefined8 *)(lVar4 + 0x90) = *(undefined8 *)(*(long *)(param_1 + 0x28) + 0x68);
  *(undefined4 *)(lVar4 + 0x98) = *(undefined4 *)(*(long *)(param_1 + 0x28) + 0x70);
  *(undefined8 *)(lVar4 + 0xa0) = *(undefined8 *)(*(long *)(param_1 + 0x28) + 0x78);
  *(undefined8 *)(lVar4 + 0xa8) = *(undefined8 *)(*(long *)(param_1 + 0x28) + 0x80);
  *(undefined4 *)(lVar4 + 0xb8) = *(undefined4 *)(*(long *)(param_1 + 0x28) + 0x88);
  lVar6 = 0x18;
  do {
    *(undefined8 *)(lVar4 + lVar6 * 8) =
         *(undefined8 *)(*(long *)(param_1 + 0x28) + -0x30 + lVar6 * 8);
    lVar6 = lVar6 + 1;
  } while (lVar6 != 0x38);
  iVar2 = 0;
  *(undefined4 *)(lVar4 + 0xb0) = *(undefined4 *)(*(long *)(param_1 + 0x28) + 400);
  *(undefined8 *)(lVar4 + 0x1c0) = 0;
  sx_xunlock(*(undefined8 *)(param_1 + 0x28),0,0);
  chan_write_k(lVar5,0,param_2,0x30);
  chan_write_k(lVar5,0x30,&local_40,4);
  if (local_40 != 0) {
    iVar3 = chan_write_user(lVar5,0x34,param_3);
    if (iVar3 != 0) {
      chanbuf_free_7b90(*(undefined8 *)(lVar4 + 0x70),lVar5);
      FUN_ffffffff805a7920(*(undefined8 *)(lVar4 + 0x70));
      uma_zfree(DAT_ffffffff8277e230,*(undefined8 *)(lVar4 + 0x70),0);
      *(undefined8 *)(lVar4 + 0x70) = 0;
      uma_zfree(DAT_ffffffff8277e228,lVar4,0);
      param_6[0x10] = 0x1f;
      param_6[0x11] = 3;
      param_6[0x12] = 2;
      param_6[0x13] = 0xa0;
      param_6[0x14] = 0;
      param_6[0x15] = 0;
      param_6[0x16] = 0;
      param_6[0x17] = 0;
      *param_6 = *param_6 | 0x3c;
      *(undefined8 *)(param_6 + 8) = param_3;
      iVar2 = iVar3;
      goto LAB_ffffffff8059f37e;
    }
  }
  *param_5 = lVar4;
LAB_ffffffff8059f37e:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar2;
}

