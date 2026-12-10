// pget_like_745120 @ ffffffff80745120  (PS5 kernel 14.22, Ghidra decompilation)


int pget_like_745120(int param_1,uint param_2,undefined8 *param_3)

{
  long lVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  long *in_GS_OFFSET;
  
  sx_slock(&allproc_lock,0,0,0);
  if (99999 < param_1) {
    puVar4 = allproc;
    if (allproc != (undefined8 *)0x0 && (char)((param_2 & 0x40) >> 6) == '\0') {
      do {
        mtx_lock_flags(puVar4 + 0x29,0,0,0);
        if (*(int *)(puVar4 + 0x17) != 0) {
          puVar3 = puVar4;
          while (puVar3 = (undefined8 *)puVar3[2], puVar3 != (undefined8 *)0x0) {
            if (*(int *)((long)puVar3 + 0x9c) == param_1) goto LAB_ffffffff80745277;
          }
        }
        mtx_unlock_flags(puVar4 + 0x29,0,0);
        puVar4 = (undefined8 *)*puVar4;
      } while (puVar4 != (undefined8 *)0x0);
    }
LAB_ffffffff807451e2:
    sx_sunlock(&allproc_lock,0,0);
    return 3;
  }
  for (puVar4 = *(undefined8 **)(DAT_ffffffff837c9e38 + ((long)param_1 & DAT_ffffffff837c9e30) * 8);
      puVar4 != (undefined8 *)0x0; puVar4 = (undefined8 *)puVar4[0x18]) {
    if (*(int *)((long)puVar4 + 0xbc) == param_1) {
      mtx_lock_flags(puVar4 + 0x29,0,0,0);
      if (*(int *)(puVar4 + 0x17) != 0) goto LAB_ffffffff80745277;
      mtx_unlock_flags(puVar4 + 0x29,0,0,0);
      if ((param_2 & 0x10) == 0) goto LAB_ffffffff8074518f;
      goto LAB_ffffffff807451e2;
    }
  }
  if ((param_2 & 0x10) != 0) goto LAB_ffffffff807451e2;
LAB_ffffffff8074518f:
  puVar4 = &DAT_ffffffff837c9e28;
  do {
    puVar4 = (undefined8 *)*puVar4;
    if (puVar4 == (undefined8 *)0x0) goto LAB_ffffffff807451e2;
  } while (*(int *)((long)puVar4 + 0xbc) != param_1);
  mtx_lock_flags(puVar4 + 0x29,0,0,0);
LAB_ffffffff80745277:
  sx_sunlock(&allproc_lock,0,0);
  if ((param_2 & 2) != 0) {
    lVar1 = *in_GS_OFFSET;
    iVar2 = maybe_pn_fileno(*(undefined8 *)(*(long *)(lVar1 + 8) + 0x40));
    if (((iVar2 == 0) && (iVar2 = 1, *(undefined8 **)(lVar1 + 8) != puVar4)) ||
       (iVar2 = p_cansee_4b0bf0(lVar1,puVar4), iVar2 != 0)) goto LAB_ffffffff8074536a;
  }
  if ((((((param_2 & 4) == 0) || (iVar2 = FUN_ffffffff804b2e50(*in_GS_OFFSET,puVar4), iVar2 == 0))
       && (((param_2 & 8) == 0 || (iVar2 = 1, *(undefined8 **)(*in_GS_OFFSET + 8) == puVar4)))) &&
      (((param_2 & 0x10) == 0 || (iVar2 = 3, (*(byte *)((long)puVar4 + 0xb1) & 0x20) == 0)))) &&
     (((param_2 & 0x20) == 0 || (iVar2 = 3, (*(byte *)((long)puVar4 + 0xb3) & 4) == 0)))) {
    if ((param_2 & 1) != 0) {
      *(int *)(puVar4 + 0x6b) = *(int *)(puVar4 + 0x6b) + 1;
      if ((*(byte *)((long)puVar4 + 0xb3) & 0x10) == 0) {
        faultin(puVar4);
      }
      mtx_unlock_flags(puVar4 + 0x29,0,0,0);
    }
    *param_3 = puVar4;
    return 0;
  }
LAB_ffffffff8074536a:
  mtx_unlock_flags(puVar4 + 0x29,0,0,0);
  return iVar2;
}

