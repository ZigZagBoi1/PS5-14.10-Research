// sys_setuid @ ffffffff804b1140  (PS5 kernel 14.22, Ghidra decompilation)


int sys_setuid(long param_1,int *param_2)

{
  int iVar1;
  long lVar2;
  int iVar3;
  undefined4 *puVar4;
  long lVar5;
  undefined4 *puVar6;
  long *in_GS_OFFSET;
  
  lVar2 = *(long *)(param_1 + 8);
  iVar1 = *param_2;
  if ((*(byte *)(*in_GS_OFFSET + 0xef) & 1) != 0) {
    func_0xffffffff8064cfc0(iVar1);
  }
  puVar4 = (undefined4 *)malloc(0x168,0xffffffff81cd3d50,0x102);
  *puVar4 = 1;
  func_0xffffffff805dd4c0(puVar4);
  *(undefined4 **)(puVar4 + 0x46) = puVar4 + 0x49;
  puVar4[0x48] = 0x10;
  lVar5 = func_0xffffffff806ab4d0(iVar1);
  mtx_lock_flags(lVar2 + 0x148,0,0,0);
  puVar6 = (undefined4 *)func_0xffffffff804b1370(lVar2,puVar4);
  if (iVar1 != puVar6[2]) {
    if (iVar1 != puVar6[1]) {
      iVar3 = func_0xffffffff80d07800(puVar6,0x32,0);
      if (iVar3 != 0) goto LAB_ffffffff804b12e4;
      if (iVar1 == puVar6[2]) goto LAB_ffffffff804b1274;
    }
    func_0xffffffff806ab7e0(*(undefined8 *)(puVar4 + 10),0xffffffff,0);
    puVar4[2] = *(undefined4 *)(lVar5 + 0x60);
    func_0xffffffff806ab640(lVar5);
    func_0xffffffff806ab650(*(undefined8 *)(puVar4 + 10));
    *(long *)(puVar4 + 10) = lVar5;
    func_0xffffffff806ab7e0(lVar5,1,0);
    *(byte *)(lVar2 + 0xb1) = *(byte *)(lVar2 + 0xb1) | 1;
    if ((*(byte *)(lVar2 + 0x381) & 2) == 0) {
      *(undefined4 *)(lVar2 + 0x378) = 0;
    }
  }
LAB_ffffffff804b1274:
  if (iVar1 != puVar6[3]) {
    puVar4[3] = iVar1;
    *(byte *)(lVar2 + 0xb1) = *(byte *)(lVar2 + 0xb1) | 1;
    if ((*(byte *)(lVar2 + 0x381) & 2) == 0) {
      *(undefined4 *)(lVar2 + 0x378) = 0;
    }
  }
  if (iVar1 != puVar6[1]) {
    puVar4[1] = *(undefined4 *)(lVar5 + 0x60);
    func_0xffffffff806ab640(lVar5);
    func_0xffffffff806ab650(*(undefined8 *)(puVar4 + 8));
    *(long *)(puVar4 + 8) = lVar5;
    *(byte *)(lVar2 + 0xb1) = *(byte *)(lVar2 + 0xb1) | 1;
    if ((*(byte *)(lVar2 + 0x381) & 2) == 0) {
      *(undefined4 *)(lVar2 + 0x378) = 0;
    }
  }
  *(undefined4 **)(lVar2 + 0x40) = puVar4;
  *(int *)(lVar2 + 0x20c) = *(int *)(lVar2 + 0x20c) + 1;
  iVar3 = 0;
  puVar4 = puVar6;
LAB_ffffffff804b12e4:
  mtx_unlock_flags(lVar2 + 0x148,0,0,0);
  func_0xffffffff806ab650(lVar5);
  func_0xffffffff804b15c0(puVar4);
  return iVar3;
}

