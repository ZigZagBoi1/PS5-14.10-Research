-- CRASH_CLASS: MODERATE
-- Compare a mapped embedded address with an invalid address. One pass only.
-- A changed return value or output is evidence that a command reads/follows
-- buffer[0]; identical output is only evidence for these exact inputs.

print("=== PROBE 289a: gc embedded-read differential ===")

local function to_num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end
local function make_syscall(num)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    t.syscall_no = num
    setmetatable(t, getmetatable(syscall.pipe))
    return t
end
local function signed(v)
    if type(v) == "table" and v.h == 0xFFFFFFFF and v.l == 0xFFFFFFFF then return -1 end
    return to_num(v)
end
local function put_str(s)
    local p = memory.alloc(#s + 1)
    for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end
    memory.write_byte(p + #s, 0)
    return p
end

local open = make_syscall(5)
local close = make_syscall(6)
local ioctl = make_syscall(54)
local fd = signed(open(uint64(put_str("/dev/gc")), uint64(2), uint64(0)))
print("open=" .. fd)
if fd < 0 then return end

local arg = memory.alloc(0x1000)
local target = memory.alloc(0x1000)
for off = 0, 0xFFC, 4 do memory.write_dword(target + off, 0x13572468) end
local valid = uint64(target)
print("valid_target=" .. tostring(valid))

local cmds = {
    0x40088137, 0xC0088101, 0xC0088111, 0xC008811B, 0xC0088133,
    0xC010810B, 0xC0108120, 0xC0108139,
    0xC0188132, 0xC0288130, 0xC030811E, 0xC0488131,
}

local function run(cmd, ptr)
    for off = 0, 0xFFC, 4 do memory.write_dword(arg + off, 0) end
    memory.write_qword(arg, ptr)
    local check = memory.read_qword(arg)
    if check.h ~= ptr.h or check.l ~= ptr.l then return false, -999, "bad pointer" end
    local ok, rv = pcall(function() return ioctl(uint64(fd), uint64(cmd), uint64(arg)) end)
    local signature = ""
    for off = 0, 0x44, 4 do
        signature = signature .. string.format("%08X", to_num(memory.read_dword(arg + off)))
    end
    return ok, ok and signed(rv) or -999, signature
end

for _, cmd in ipairs(cmds) do
    local ok1, rv1, sig1 = run(cmd, valid)
    local ok2, rv2, sig2 = run(cmd, uint64(1))
    -- The first qword intentionally differs. Compare the remaining output.
    local output_diff = sig1:sub(17) ~= sig2:sub(17)
    print(string.format("cmd=0x%08X mapped=%s/%d invalid=%s/%d output_diff=%s",
        cmd, tostring(ok1), rv1, tostring(ok2), rv2, tostring(output_diff)))
    if rv1 ~= rv2 or output_diff then
        print("  *** SEMANTIC DIFFERENCE ***")
    end
end

close(uint64(fd))
print("=== PROBE 289a COMPLETE ===")
