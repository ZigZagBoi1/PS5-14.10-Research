// hv_iommu_set_guest_buffers @ ffffffff80e42ba0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8
hv_iommu_set_guest_buffers
          (undefined8 param_1,undefined4 param_2,undefined8 param_3,undefined8 *param_4,
          undefined4 *param_5)

{
  vmmcall();
  *param_4 = param_3;
  *param_5 = param_2;
  return 6;
}

