// ipmi_create_kid @ ffffffff80816c00  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 ipmi_create_kid(uint param_1,undefined8 param_2,int *param_3,undefined8 *param_4)

{
  long lVar1;
  code *pcVar2;
  int iVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  uint uVar7;
  long lVar8;
  long *in_GS_OFFSET;
  undefined8 local_40;
  long local_38;
  
  local_38 = __stack_chk_guard;
  lVar4 = uma_zalloc(DAT_ffffffff8392a0a0,0,0x102);
  uVar5 = 0x23;
  if (lVar4 == 0) goto LAB_ffffffff80816f2f;
  FUN_ffffffff80b67ac0(lVar4,param_2,0x20);
  uVar7 = param_1 - 0x8001;
  if ((7 < uVar7) || ((0x8bU >> ((byte)uVar7 & 0x1f) & 1) == 0)) {
    FUN_ffffffff80a01050();
    FUN_ffffffff80a00fa0(0xffffffff80816f4f,(long)(int)param_1);
    uVar5 = 0xc;
LAB_ffffffff80816f6f:
    FUN_ffffffff80ec8050(uVar5,"unexpected type(%d)\n",param_1);
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  uVar5 = *(undefined8 *)(&PTR_DAT_ffffffff810b5700)[uVar7];
  puVar6 = (undefined8 *)uma_zalloc(uVar5,0,0x102);
  if (puVar6 == (undefined8 *)0x0) {
    printf("[IPMIMGR](%d):ERROR: ",0xd9);
    printf("uma_zalloc()=NULL\n");
    uma_zfree(DAT_ffffffff8392a0a0,lVar4,0);
  }
  else {
    *puVar6 = 1;
    lVar1 = *in_GS_OFFSET;
    *(undefined4 *)(puVar6 + 2) = *(undefined4 *)(*(long *)(lVar1 + 8) + 0xbc);
    *(uint *)((long)puVar6 + 0xc) = param_1;
    puVar6[3] = lVar4;
    LOCK();
    UNLOCK();
    iVar3 = DAT_ffffffff8392a0c8 + 1;
    *(int *)(puVar6 + 4) = DAT_ffffffff8392a0c8;
    DAT_ffffffff8392a0c8 = iVar3;
    switch((ulong)uVar7) {
    case 0:
      FUN_ffffffff808fcf70(puVar6);
      break;
    case 1:
      FUN_ffffffff8059de40(puVar6);
      break;
    default:
      FUN_ffffffff80a01050();
      FUN_ffffffff80a00fa0(0xffffffff80816f7b,param_1);
      uVar5 = 0x10;
      goto LAB_ffffffff80816f6f;
    case 3:
      FUN_ffffffff808fd000(puVar6);
      break;
    case 7:
      FUN_ffffffff805a8080(puVar6);
    }
    iVar3 = id_alloc(DAT_ffffffff8277e210,&local_40);
    if (iVar3 != -1) {
      mtx_lock_flags(*(long *)(lVar1 + 8) + 0x148,0,0,0);
      uVar7 = param_1 & 0xffff;
      if ((short)param_1 == -0x7ffc) {
        lVar8 = *(long *)(lVar1 + 8);
        if (0x7f < *(uint *)(lVar8 + 0x544)) {
LAB_ffffffff80816ea1:
          mtx_unlock_flags(lVar8 + 0x148,0,0,0);
          printf("[IPMIMGR](%d):ERROR: ",0x127);
          printf("createKid(), exceed limit, type=0x%08x [p:0x%08x:%s]\n",param_1,
                 *(undefined4 *)(*(long *)(lVar1 + 8) + 0xbc),*(long *)(lVar1 + 8) + 0x5e4);
          uma_zfree(uVar5,puVar6,0);
          uma_zfree(DAT_ffffffff8392a0a0,lVar4,0);
          id_delete(DAT_ffffffff8277e210,iVar3,local_40);
          id_unlock(local_40);
          goto LAB_ffffffff80816f2a;
        }
        *(uint *)(lVar8 + 0x544) = *(uint *)(lVar8 + 0x544) + 1;
      }
      else if (uVar7 == 0x8002) {
        lVar8 = *(long *)(lVar1 + 8);
        if (0x17f < *(uint *)(lVar8 + 0x548)) goto LAB_ffffffff80816ea1;
        *(uint *)(lVar8 + 0x548) = *(uint *)(lVar8 + 0x548) + 1;
      }
      else if (uVar7 == 0x8001) {
        lVar8 = *(long *)(lVar1 + 8);
        if (0x3f < *(uint *)(lVar8 + 0x540)) goto LAB_ffffffff80816ea1;
        *(uint *)(lVar8 + 0x540) = *(uint *)(lVar8 + 0x540) + 1;
      }
      mtx_unlock_flags(*(long *)(lVar1 + 8) + 0x148,0,0,0);
      *(int *)(puVar6 + 1) = iVar3;
      id_set(local_40,uVar7,puVar6,lVar4);
      id_unlock(local_40);
      if (param_4 != (undefined8 *)0x0) {
        *param_4 = puVar6;
      }
      if (param_3 != (int *)0x0) {
        *param_3 = iVar3;
      }
      uVar5 = 0;
      goto LAB_ffffffff80816f2f;
    }
    printf("[IPMIMGR](%d):ERROR: ",0xfc);
    printf("id_alloc()=0x%08X\n",0xffffffff);
    uma_zfree(uVar5,puVar6,0);
    uma_zfree(DAT_ffffffff8392a0a0,lVar4,0);
  }
LAB_ffffffff80816f2a:
  uVar5 = 0x23;
LAB_ffffffff80816f2f:
  if (__stack_chk_guard != local_38) {
    FUN_ffffffff80909b60();
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  return uVar5;
}

