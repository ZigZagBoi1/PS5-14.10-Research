// hv_iommu_unbind_pasid @ ffffffff80e42c00  (PS5 kernel 14.22, Ghidra decompilation)


undefined8 hv_iommu_unbind_pasid(void)

{
  vmmcall();
  return 9;
}

