// hv_iommu_bind_pasid @ ffffffff80e42be0  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 hv_iommu_bind_pasid(void)

{
  vmmcall();
  return 8;
}

