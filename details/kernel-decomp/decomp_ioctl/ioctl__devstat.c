// ioctl__devstat @ ffffffff8087fee0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined8
ioctl__devstat(undefined8 param_1,long param_2,long *param_3,undefined8 param_4,undefined8 param_5)

{
  undefined8 uVar1;
  long lVar2;
  undefined8 *puVar3;
  
  uVar1 = priv_check(param_5,0x2ab);
  if (((int)uVar1 == 0) && (uVar1 = 0x19, param_2 == 0x40086481)) {
    mtx_lock_flags(&DAT_ffffffff83a6b0c0,0,0,0);
    puVar3 = &DAT_ffffffff82431570;
    lVar2 = -0x4000;
    do {
      puVar3 = (undefined8 *)*puVar3;
      lVar2 = lVar2 + 0x4000;
    } while (puVar3 != (undefined8 *)0x0);
    *param_3 = lVar2;
    mtx_unlock_flags(&DAT_ffffffff83a6b0c0,0,0,0);
    uVar1 = 0;
  }
  return uVar1;
}

