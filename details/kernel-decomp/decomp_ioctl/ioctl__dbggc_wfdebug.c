// ioctl__dbggc_wfdebug @ ffffffff8055c5c0  (PS5 kernel 14.22, Ghidra decompilation)


/* name basis: cdevsw */

undefined4 ioctl__dbggc_wfdebug(undefined8 param_1,long param_2,undefined8 param_3)

{
  undefined4 uVar1;
  
  sx_xlock(&DAT_ffffffff8369fdc8,0,0,0);
  uVar1 = 0x16;
  if (param_2 < 0xc010b11b) {
    switch(param_2) {
    case 0xc008b109:
      uVar1 = dbggc_wfdebug_debugresume_wavefront(param_3);
      break;
    case 0xc008b10a:
      uVar1 = dbggc_wfdebug_debugresume_all_wavefronts(param_3);
      break;
    case 0xc008b10b:
      uVar1 = dbggc_wfdebug_commence_singlestep_wavefront(param_3);
      break;
    case 0xc008b10c:
      uVar1 = dbggc_wfdebug_wait_singlestep_wavefront_complete(param_3);
      break;
    case 0xc008b10d:
    case 0xc008b10e:
    case 0xc008b111:
    case 0xc008b112:
    case 0xc008b114:
    case 0xc008b115:
    case 0xc008b116:
    case 0xc008b117:
    case 0xc008b118:
    case 0xc008b119:
    case 0xc008b11a:
    case 0xc008b11b:
    case 0xc008b11c:
    case 0xc008b11d:
    case 0xc008b11e:
    case 0xc008b11f:
    case 0xc008b120:
    case 0xc008b121:
    case 0xc008b122:
    case 0xc008b123:
    case 0xc008b124:
    case 0xc008b125:
    case 0xc008b126:
    case 0xc008b127:
      break;
    case 0xc008b10f:
      uVar1 = dbggc_wfdebug_update_mini_wavefront_state(param_3);
      break;
    case 0xc008b110:
      uVar1 = dbggc_wfdebug_has_sendmsg_happened(param_3);
      break;
    case 0xc008b113:
      uVar1 = FUN_ffffffff805a3ad0(param_3);
      break;
    case 0xc008b128:
      uVar1 = dbggc_wfdebug_mark_gpuprintf_job_done(param_3);
      break;
    case 0xc008b129:
      uVar1 = FUN_ffffffff805a3cc0(param_3);
      break;
    default:
      switch(param_2) {
      case 0xc004b111:
        uVar1 = dbggc_wfdebug_gpupadebug_operation_inc(param_3);
        break;
      case 0xc004b112:
        uVar1 = dbggc_wfdebug_gpupadebug_operation_dec(param_3);
        break;
      case 0xc004b113:
      case 0xc004b114:
      case 0xc004b115:
      case 0xc004b116:
      case 0xc004b117:
      case 0xc004b119:
      case 0xc004b11b:
      case 0xc004b11c:
      case 0xc004b11d:
      case 0xc004b11e:
      case 0xc004b11f:
      case 0xc004b121:
      case 0xc004b122:
      case 0xc004b123:
      case 0xc004b124:
      case 0xc004b125:
      case 0xc004b126:
      case 0xc004b127:
      case 0xc004b128:
      case 0xc004b129:
      case 0xc004b12a:
        break;
      case 0xc004b118:
        uVar1 = FUN_ffffffff805ebf60(param_3);
        break;
      case 0xc004b11a:
        uVar1 = FUN_ffffffff805a39e0(param_3);
        break;
      case 0xc004b120:
        uVar1 = FUN_ffffffff804e73e0(param_3);
        break;
      case 0xc004b12b:
        uVar1 = FUN_ffffffff80d03ba0(param_3);
        break;
      default:
        switch(param_2) {
        case 0xc00cb114:
          uVar1 = dbggc_wfdebug_set_precise_mem_exceptions_mode(param_3);
          break;
        case 0xc00cb115:
          uVar1 = dbggc_wfdebug_get_precise_mem_exceptions_mode(param_3);
          break;
        case 0xc00cb11c:
          uVar1 = dbggc_wfdebug_set_enabled_global_exceptions(param_3);
          break;
        case 0xc00cb11d:
          uVar1 = dbggc_wfdebug_get_enabled_global_exceptions(param_3);
          break;
        case 0xc00cb123:
          uVar1 = dbggc_wfdebug_set_behavior_options_se(param_3);
          break;
        case 0xc00cb124:
          uVar1 = dbggc_wfdebug_get_behavior_options_se(param_3);
        }
      }
    }
  }
  else if (param_2 < 0xc028b105) {
    if (param_2 < 0xc018b117) {
      if (param_2 < 0xc014b101) {
        if (param_2 == 0xc010b11b) {
          uVar1 = dbggc_wfdebug_copy_out_simd_state(param_3);
        }
        else if (param_2 == 0xc010b12a) {
          uVar1 = FUN_ffffffff80bc8e60(param_3);
        }
      }
      else if (param_2 == 0xc014b101) {
        uVar1 = dbggc_wfdebug_read_sq_indirect_register(param_3);
      }
      else if (param_2 == 0xc014b102) {
        uVar1 = dbggc_wfdebug_write_sq_indirect_register(param_3);
      }
      else if (param_2 == 0xc014b108) {
        uVar1 = FUN_ffffffff808e94a0(param_3);
      }
    }
    else {
      switch(param_2) {
      case 0xc020b103:
        uVar1 = dbggc_wfdebug_get_tcp_address_watch(param_3);
        break;
      case 0xc020b104:
        uVar1 = dbggc_wfdebug_set_tcp_address_watch(param_3);
        break;
      case 0xc020b105:
      case 0xc020b106:
      case 0xc020b107:
      case 0xc020b108:
      case 0xc020b109:
      case 0xc020b10a:
      case 0xc020b10b:
      case 0xc020b10c:
      case 0xc020b10e:
      case 0xc020b10f:
      case 0xc020b110:
      case 0xc020b111:
      case 0xc020b112:
      case 0xc020b113:
      case 0xc020b114:
      case 0xc020b115:
      case 0xc020b116:
      case 0xc020b117:
      case 0xc020b118:
      case 0xc020b119:
      case 0xc020b11a:
      case 0xc020b11b:
      case 0xc020b11c:
      case 0xc020b11d:
      case 0xc020b11e:
      case 0xc020b11f:
      case 0xc020b120:
        break;
      case 0xc020b10d:
        uVar1 = dbggc_wfdebug_ioctl_read_lds(param_3);
        break;
      case 0xc020b121:
        uVar1 = dbggc_wfdebug_get_sq_address_watch(param_3);
        break;
      case 0xc020b122:
        uVar1 = dbggc_wfdebug_set_sq_address_watch(param_3);
        break;
      default:
        if (param_2 == 0xc018b117) {
          uVar1 = FUN_ffffffff805ebf40(param_3);
        }
        else if (param_2 == 0xc018b119) {
          uVar1 = FUN_ffffffff805ebf70(param_3);
        }
      }
    }
  }
  else if (param_2 < 0xc058b107) {
    switch(param_2) {
    case 0xc028b105:
      uVar1 = FUN_ffffffff80a96550(param_3);
      break;
    case 0xc028b106:
      uVar1 = FUN_ffffffff80a967b0(param_3);
      break;
    case 0xc028b107:
    case 0xc028b108:
    case 0xc028b109:
    case 0xc028b10a:
    case 0xc028b10b:
    case 0xc028b10c:
    case 0xc028b10d:
    case 0xc028b10e:
    case 0xc028b10f:
    case 0xc028b110:
    case 0xc028b111:
    case 0xc028b112:
    case 0xc028b113:
    case 0xc028b114:
    case 0xc028b115:
    case 0xc028b116:
    case 0xc028b117:
    case 0xc028b118:
    case 0xc028b119:
    case 0xc028b11a:
    case 0xc028b11b:
    case 0xc028b11c:
    case 0xc028b11d:
    case 0xc028b11e:
    case 0xc028b11f:
    case 0xc028b120:
    case 0xc028b121:
    case 0xc028b122:
    case 0xc028b123:
    case 0xc028b124:
      break;
    case 0xc028b125:
      uVar1 = FUN_ffffffff806dd460(param_3);
      break;
    case 0xc028b126:
      uVar1 = dbggc_wfdebug_get_behavior_options_global(param_3);
      break;
    default:
      if (param_2 == 0xc048b116) {
        uVar1 = dbggc_wfdebug_get_process_details(param_3);
      }
    }
  }
  else if (param_2 < 0xc1a0b11e) {
    if (param_2 == 0xc058b107) {
      uVar1 = dbggc_wfdebug_copy_out_mini_wavefront_state(param_3);
    }
    else if (param_2 == 0xc0c0b127) {
      uVar1 = dbggc_wfdebug_get_gpuprintf_job_data(param_3);
    }
  }
  else if (param_2 == 0xc1a0b11e) {
    uVar1 = dbggc_wfdebug_set_pixel_picker(param_3);
  }
  else if (param_2 == 0xc1a0b11f) {
    uVar1 = dbggc_wfdebug_get_pixel_picker(param_3);
  }
  sx_xunlock(&DAT_ffffffff8369fdc8,0,0);
  return uVar1;
}

