// hv_iommu_enable_device @ ffffffff80e42bc0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 hv_iommu_enable_device(void)

{
  vmmcall();
  return 7;
}

