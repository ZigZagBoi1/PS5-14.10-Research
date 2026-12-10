// ioctl__ttyil @ ffffffff808399c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

int ioctl__ttyil(long param_1,long param_2,undefined8 *param_3,undefined8 param_4,undefined8 param_5
                )

{
  undefined4 uVar1;
  long *plVar2;
  code *pcVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  int iVar6;
  
  plVar2 = *(long **)(param_1 + 0xa8);
  mtx_lock_flags(*plVar2 + 0x18,0,0,0);
  iVar6 = 0x13;
  if ((*(byte *)(plVar2 + 7) & 0x40) == 0) {
    uVar1 = *(undefined4 *)(param_1 + 0x58);
    pcVar3 = *(code **)(plVar2[0x52] + 0x30);
    if (pcVar3 != (code *)&LAB_ffffffff80479cd0) {
      acl_free(&DAT_ffffffff8242d8a0,pcVar3);
    }
    iVar6 = (*pcVar3)(plVar2,uVar1,param_2,param_3,param_5);
    if (iVar6 == -3) {
      iVar6 = 0x19;
      if (param_2 < 0x402c7413) {
        if (param_2 == 0x4004741a) {
          *(undefined4 *)param_3 = 0;
        }
        else {
          if (param_2 != 0x40087468) goto LAB_ffffffff80839b25;
          bzero(param_3,8);
        }
      }
      else if (param_2 == 0x802c7414) {
        iVar6 = priv_check(param_5,0x100);
        if (iVar6 != 0) goto LAB_ffffffff80839b25;
        puVar4 = *(undefined8 **)(param_1 + 0xb0);
        *(undefined4 *)(puVar4 + 5) = *(undefined4 *)(param_3 + 5);
        puVar4[4] = param_3[4];
        puVar4[3] = param_3[3];
        puVar4[2] = param_3[2];
        uVar5 = *param_3;
        puVar4[1] = param_3[1];
        *puVar4 = uVar5;
      }
      else {
        if (param_2 != 0x402c7413) goto LAB_ffffffff80839b25;
        puVar4 = *(undefined8 **)(param_1 + 0xb0);
        *(undefined4 *)(param_3 + 5) = *(undefined4 *)(puVar4 + 5);
        param_3[4] = puVar4[4];
        param_3[3] = puVar4[3];
        param_3[2] = puVar4[2];
        uVar5 = *puVar4;
        param_3[1] = puVar4[1];
        *param_3 = uVar5;
      }
      iVar6 = 0;
    }
  }
LAB_ffffffff80839b25:
  mtx_unlock_flags(*plVar2 + 0x18,0,0,0);
  return iVar6;
}

