// sx_init_flags @ ffffffff80e786b0  (PS5 kernel 14.22, Ghidra decompilation)


void sx_init_flags(long param_1,undefined8 param_2,uint param_3)

{
  func_0xffffffff80c415e0
            (param_1,0xffffffff82e407f0,param_2,0,
             ((param_3 & 2) << 0x1b | param_3 & 0x10 | param_3 << 0xf & 0x20000 |
              (param_3 & 0x20) << 0xe | param_3 << 0xf & 0x40000 | (param_3 & 0x40) << 0x17 |
              (param_3 & 1) << 0x16 | 0x300000) ^ 0x20000);
  *(undefined8 *)(param_1 + 0x18) = 1;
  *(undefined4 *)(param_1 + 0xc) = 0;
  return;
}

