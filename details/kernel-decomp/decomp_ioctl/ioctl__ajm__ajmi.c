// ioctl__ajm__ajmi @ ffffffff808b00b0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw | other evidence: ajm_ioctl (cdevsw) */

int ioctl__ajm__ajmi(undefined8 param_1,long param_2,undefined4 *param_3)

{
  code *pcVar1;
  char cVar2;
  int iVar3;
  undefined4 uVar4;
  uint uVar5;
  long *in_GS_OFFSET;
  long local_30;
  long local_28;
  
  local_28 = __stack_chk_guard;
  if (((uint)param_2 & 0x1fff0000) == 0x280000) {
    iVar3 = FUN_ffffffff806a4c60(&local_30);
    if (iVar3 != 0) goto switchD_ffffffff808b013b_caseD_c028890e;
    if (param_3 != (undefined4 *)0x0) {
      iVar3 = 0x16;
      if (local_30 == 0) goto switchD_ffffffff808b013b_caseD_c028890e;
      if (*(int *)(DAT_ffffffff83b44ca8 + 8) == 0) {
        uVar4 = 0x80931007;
      }
      else {
        iVar3 = 0x2d;
        uVar4 = 0;
        switch(param_2) {
        case 0xc0288900:
          break;
        case 0xc0288901:
          uVar4 = FUN_ffffffff8091c290(local_30,*(undefined8 *)(param_3 + 2),param_3[4]);
          break;
        case 0xc0288902:
          uVar4 = FUN_ffffffff8091c470(local_30,*(undefined8 *)(param_3 + 2));
          break;
        case 0xc0288903:
          cVar2 = ajmCodecHasPrivilege(local_30,param_3[2]);
          uVar4 = 0x80930008;
          if (cVar2 != '\0') {
            uVar4 = ajmCodecRegister(local_30,param_3[2]);
          }
          break;
        case 0xc0288904:
          uVar4 = ajmCodecUnregister(local_30,param_3[2]);
          break;
        case 0xc0288905:
          uVar4 = FUN_ffffffff8082ca90(local_30,param_3[4],*(undefined8 *)(param_3 + 2),param_3 + 5)
          ;
          break;
        case 0xc0288906:
          uVar4 = FUN_ffffffff8082de00(local_30,param_3[2]);
          break;
        case 0xc0288907:
          uVar4 = FUN_ffffffff809006f0
                            (local_30,*(undefined8 *)(param_3 + 2),param_3[4],param_3[5],
                             *(undefined8 *)(param_3 + 6),param_3 + 8);
          break;
        case 0xc0288908:
          uVar4 = ajmBatchWait(local_30,param_3[2],param_3[3],*(undefined8 *)(param_3 + 4));
          break;
        case 0xc0288909:
          uVar4 = FUN_ffffffff80a89e80(local_30,param_3[2]);
          break;
        case 0xc028890a:
          uVar4 = FUN_ffffffff8082d330(local_30,param_3[4],*(undefined8 *)(param_3 + 2),param_3[5]);
          break;
        case 0xc028890b:
          uVar4 = FUN_ffffffff8082da50(local_30,param_3[4],*(undefined8 *)(param_3 + 2),param_3[5]);
          break;
        case 0xc028890c:
          uVar4 = FUN_ffffffff8082e240(local_30,param_3[4],*(undefined8 *)(param_3 + 2));
          break;
        case 0xc028890d:
          uVar4 = FUN_ffffffff8082e3d0(local_30,param_3[4],*(undefined8 *)(param_3 + 2));
          break;
        case 0xc028890e:
        case 0xc028890f:
        case 0xc0288910:
        case 0xc0288911:
        case 0xc0288912:
        case 0xc0288913:
        case 0xc0288914:
        case 0xc0288915:
        case 0xc0288916:
        case 0xc0288917:
        case 0xc0288918:
        case 0xc0288919:
        case 0xc028891a:
        case 0xc028891b:
        case 0xc028891c:
        case 0xc028891d:
        case 0xc028891e:
        case 0xc028891f:
        case 0xc0288920:
        case 0xc0288921:
        case 0xc0288922:
        case 0xc0288923:
        case 0xc0288924:
        case 0xc0288925:
        case 0xc0288926:
        case 0xc0288927:
        case 0xc0288928:
        case 0xc0288929:
        case 0xc028892a:
        case 0xc028892b:
        case 0xc028892d:
        case 0xc028892e:
        case 0xc028892f:
        case 0xc0288930:
        case 0xc0288931:
        case 0xc0288932:
        case 0xc0288933:
        case 0xc0288934:
        case 0xc0288935:
        case 0xc0288936:
        case 0xc0288937:
        case 0xc0288938:
        case 0xc0288939:
        case 0xc028893a:
        case 0xc028893b:
        case 0xc028893c:
        case 0xc028893d:
        case 0xc028893e:
        case 0xc028893f:
        case 0xc0288940:
        case 0xc0288941:
        case 0xc0288942:
        case 0xc0288943:
        case 0xc0288944:
        case 0xc0288945:
        case 0xc0288946:
        case 0xc0288947:
        case 0xc0288948:
        case 0xc0288949:
        case 0xc028894a:
        case 0xc028894b:
        case 0xc028894c:
        case 0xc028894d:
        case 0xc028894e:
        case 0xc028894f:
        case 0xc0288950:
        case 0xc0288951:
        case 0xc0288952:
        case 0xc0288953:
        case 0xc0288954:
        case 0xc0288955:
        case 0xc0288956:
        case 0xc0288957:
        case 0xc0288958:
        case 0xc0288959:
        case 0xc028895a:
        case 0xc028895b:
        case 0xc028895c:
        case 0xc028895d:
        case 0xc028895e:
        case 0xc028895f:
        case 0xc0288960:
        case 0xc0288961:
        case 0xc0288962:
        case 0xc0288963:
        case 0xc0288966:
        case 0xc0288967:
        case 0xc0288968:
        case 0xc0288969:
        case 0xc028896a:
        case 0xc028896b:
        case 0xc028896c:
        case 0xc028896d:
        case 0xc028896e:
        case 0xc028896f:
        case 0xc0288970:
        case 0xc0288971:
        case 0xc0288972:
        case 0xc0288973:
        case 0xc0288974:
        case 0xc0288975:
        case 0xc0288976:
        case 0xc0288977:
        case 0xc0288978:
        case 0xc0288979:
        case 0xc028897a:
        case 0xc028897b:
        case 0xc028897c:
        case 0xc028897d:
        case 0xc028897e:
        case 0xc028897f:
        case 0xc0288980:
        case 0xc0288981:
        case 0xc0288982:
        case 0xc0288983:
        case 0xc0288984:
        case 0xc0288985:
        case 0xc0288986:
        case 0xc0288987:
        case 0xc0288988:
        case 0xc0288989:
        case 0xc028898a:
        case 0xc028898b:
        case 0xc028898c:
        case 0xc028898d:
        case 0xc028898e:
        case 0xc028898f:
          goto switchD_ffffffff808b013b_caseD_c028890e;
        case 0xc028892c:
          uVar4 = FUN_ffffffff80a8a8a0
                            (local_30,param_3[2],*(undefined8 *)(param_3 + 4),
                             *(undefined8 *)(param_3 + 6));
          break;
        case 0xc0288964:
          if (((*(long *)(local_30 + 0x50) == 0) ||
              (uVar5 = FUN_ffffffff80c07cd0(), 0xffffff < uVar5)) &&
             (iVar3 = ucred_caps0_bit62(*(undefined8 *)(*in_GS_OFFSET + 0x140)), iVar3 != 0)) {
            FUN_ffffffff80ae1560(printf);
          }
          uVar4 = 0;
          break;
        case 0xc0288965:
          uVar4 = FUN_ffffffff8082e4f0(local_30,*(undefined8 *)(param_3 + 2));
          break;
        case 0xc0288990:
          uVar4 = ajmTelemetryGetLog(local_30,param_3 + 2,*(undefined8 *)(param_3 + 4));
          break;
        case 0xc0288991:
          FUN_ffffffff80ae20f0();
          uVar4 = 0;
          break;
        default:
          if (param_2 != 0xc02889c8) goto switchD_ffffffff808b013b_caseD_c028890e;
          uVar4 = FUN_ffffffff808031a0(local_30,param_3[2],*(undefined8 *)(param_3 + 4));
        }
      }
      iVar3 = 0;
      *param_3 = uVar4;
      goto switchD_ffffffff808b013b_caseD_c028890e;
    }
  }
  iVar3 = 0x16;
switchD_ffffffff808b013b_caseD_c028890e:
  if (__stack_chk_guard != local_28) {
    __stack_chk_fail();
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return iVar3;
}

